//! RPC handlers for getdescriptorinfo and analyzepsbt.
//!
//! These are the two JSON-RPC methods that blvm-miniscript overrides at runtime
//! via `NodeAPI::register_core_rpc_override`.  The logic is migrated from
//! `blvm-node/src/miniscript.rs` and `blvm-node/src/rpc/miniscript.rs`.

use miniscript::bitcoin;
use miniscript::bitcoin::psbt::Psbt;
use miniscript::descriptor::checksum::Engine;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{Value, json};
use std::str::FromStr;

const SATS_PER_BTC: f64 = 100_000_000.0;

/// P2PKH / P2SH / P2WPKH / P2WSH / P2TR detection (opcode-level, no blvm-protocol dep).
fn script_type(bytes: &[u8]) -> &'static str {
    if bytes.len() == 25
        && bytes[0] == 0x76
        && bytes[1] == 0xa9
        && bytes[2] == 0x14
        && bytes[23] == 0x88
        && bytes[24] == 0xac
    {
        return "P2PKH";
    }
    if bytes.len() == 23 && bytes[0] == 0xa9 && bytes[1] == 0x14 && bytes[22] == 0x87 {
        return "P2SH";
    }
    if bytes.len() == 22 && bytes[0] == 0x00 && bytes[1] == 0x14 {
        return "P2WPKH";
    }
    if bytes.len() == 34 && bytes[0] == 0x00 && bytes[1] == 0x20 {
        return "P2WSH";
    }
    if bytes.len() == 34 && bytes[0] == 0x51 && bytes[1] == 0x20 {
        return "P2TR";
    }
    if bytes.len() == 35 && bytes[0] == 0x21 && bytes[34] == 0xac {
        return "P2PK";
    }
    "Unknown"
}

fn descriptor_body(descriptor: &str) -> &str {
    match descriptor.rfind('#') {
        Some(pos) => &descriptor[..pos],
        None => descriptor,
    }
}

fn descriptor_checksum(descriptor: &str) -> Result<String, String> {
    let mut engine = Engine::new();
    engine
        .input(descriptor_body(descriptor))
        .map_err(|error| error.to_string())?;
    Ok(engine.checksum().to_string())
}

fn sats_to_btc(sats: i64) -> f64 {
    sats as f64 / SATS_PER_BTC
}

fn sats_i64(value: bitcoin::Amount) -> Result<i64, String> {
    let sats = value.to_sat();
    if sats > bitcoin::Amount::MAX_MONEY.to_sat() {
        return Err("PSBT amount exceeds MAX_MONEY".to_string());
    }
    i64::try_from(sats).map_err(|_| "PSBT amount overflow".to_string())
}

fn verified_non_witness_utxo(psbt: &Psbt, index: usize) -> Result<Option<&bitcoin::TxOut>, String> {
    let Some(input) = psbt.inputs.get(index) else {
        return Ok(None);
    };
    let Some(tx) = input.non_witness_utxo.as_ref() else {
        return Ok(None);
    };
    let Some(prevout) = psbt
        .unsigned_tx
        .input
        .get(index)
        .map(|txin| txin.previous_output)
    else {
        return Ok(None);
    };
    if tx.compute_txid() != prevout.txid {
        return Err("non_witness_utxo txid does not match the input prevout".to_string());
    }
    Ok(tx.output.get(prevout.vout as usize))
}

fn input_utxo_value(psbt: &Psbt, index: usize) -> Result<Option<i64>, String> {
    let Some(input) = psbt.inputs.get(index) else {
        return Ok(None);
    };
    if let Some(utxo) = &input.witness_utxo {
        return Ok(Some(sats_i64(utxo.value)?));
    }
    match verified_non_witness_utxo(psbt, index)? {
        Some(output) => Ok(Some(sats_i64(output.value)?)),
        None => Ok(None),
    }
}

fn input_script(psbt: &Psbt, index: usize) -> Result<Option<bitcoin::ScriptBuf>, String> {
    let Some(input) = psbt.inputs.get(index) else {
        return Ok(None);
    };
    if let Some(utxo) = &input.witness_utxo {
        return Ok(Some(utxo.script_pubkey.clone()));
    }
    Ok(verified_non_witness_utxo(psbt, index)?.map(|output| output.script_pubkey.clone()))
}

fn input_is_final(input: &miniscript::bitcoin::psbt::Input) -> bool {
    input.final_script_sig.is_some() || input.final_script_witness.is_some()
}

fn input_is_signed(input: &miniscript::bitcoin::psbt::Input) -> bool {
    !input.partial_sigs.is_empty()
        || input.tap_key_sig.is_some()
        || !input.tap_script_sigs.is_empty()
}

fn missing_scripts(input: &miniscript::bitcoin::psbt::Input, script: &bitcoin::Script) -> bool {
    if script.is_p2sh() && input.redeem_script.is_none() {
        return true;
    }
    if script.is_p2wsh() && input.witness_script.is_none() {
        return true;
    }
    if let Some(redeem) = &input.redeem_script
        && redeem.is_p2wsh()
        && input.witness_script.is_none()
    {
        return true;
    }
    false
}

/// Core `AnalyzePSBT` next role for one input.
fn input_next_role(psbt: &Psbt, index: usize) -> &'static str {
    let Some(input) = psbt.inputs.get(index) else {
        return "updater";
    };
    if input_utxo_value(psbt, index).ok().flatten().is_none() {
        return "updater";
    }
    if input_is_final(input) {
        return "extractor";
    }
    if let Ok(Some(script)) = input_script(psbt, index)
        && missing_scripts(input, script.as_script())
    {
        return "updater";
    }
    if input_is_signed(input) {
        "finalizer"
    } else {
        "signer"
    }
}

fn role_rank(role: &str) -> u8 {
    match role {
        "updater" => 1,
        "signer" => 2,
        "finalizer" => 3,
        "extractor" => 4,
        _ => 0,
    }
}

// ── RPC: getdescriptorinfo ────────────────────────────────────────────────────

pub fn get_descriptor_info(params: &Value) -> Result<Value, String> {
    let descriptor_str = params
        .get(0)
        .and_then(|v| v.as_str())
        .ok_or_else(|| "descriptor string required".to_string())?;

    let descriptor = Descriptor::<DescriptorPublicKey>::from_str(descriptor_str)
        .map_err(|error| error.to_string())?;
    let checksum = descriptor_checksum(descriptor_str)?;
    let single = if descriptor.is_multipath() {
        descriptor
            .clone()
            .into_single_descriptors()
            .map_err(|error| error.to_string())?
            .into_iter()
            .next()
            .ok_or_else(|| "multipath descriptor produced no single-path form".to_string())?
    } else {
        descriptor.clone()
    };
    let concrete = single
        .at_derivation_index(0)
        .map_err(|error| error.to_string())?;
    let script_bytes: Vec<u8> = concrete.script_pubkey().into();
    // rust-miniscript `Display` is already canonical and includes its own checksum.
    // Core returns that string in `descriptor` and the input checksum separately.
    let canonical = descriptor.to_string();

    Ok(json!({
        "descriptor": canonical,
        "checksum": checksum,
        "isrange": descriptor.has_wildcard(),
        "issolvable": true,
        "hasprivatekeys": false,
        "scripttype": script_type(&script_bytes),
    }))
}

// ── RPC: analyzepsbt ─────────────────────────────────────────────────────────

pub fn analyze_psbt(params: &Value) -> Result<Value, String> {
    let psbt_str = params
        .get(0)
        .and_then(|v| v.as_str())
        .ok_or_else(|| "PSBT string required".to_string())?;

    use base64::{Engine as _, engine::general_purpose};
    let psbt_bytes = general_purpose::STANDARD
        .decode(psbt_str)
        .map_err(|error| format!("Invalid PSBT base64: {error}"))?;
    let psbt =
        Psbt::deserialize(&psbt_bytes).map_err(|error| format!("Failed to parse PSBT: {error}"))?;

    let mut input_analyses = Vec::new();
    let mut next = if psbt.inputs.is_empty() {
        "updater"
    } else {
        "extractor"
    };
    let mut calc_fee = !psbt.inputs.is_empty();
    let mut in_amt = 0i64;

    for (index, input) in psbt.inputs.iter().enumerate() {
        let utxo_value = input_utxo_value(&psbt, index)?;
        let has_utxo = utxo_value.is_some();
        let role = input_next_role(&psbt, index);
        if role_rank(role) < role_rank(next) {
            next = role;
        }
        if let Some(value) = utxo_value {
            in_amt = in_amt
                .checked_add(value)
                .ok_or_else(|| "PSBT input amount overflow".to_string())?;
        } else {
            calc_fee = false;
        }

        let mut info = json!({
            "has_utxo": has_utxo,
            "is_final": has_utxo && input_is_final(input),
            "next": role,
            "has_final_script_sig": input.final_script_sig.is_some(),
            "has_final_script_witness": input.final_script_witness.is_some(),
        });
        if let Some(script) = input_script(&psbt, index)? {
            info["script_type"] = json!(script_type(script.as_bytes()));
        }
        input_analyses.push(info);
    }

    let mut result = json!({
        "inputs": input_analyses,
        "next": next,
    });

    if calc_fee {
        let mut out_amt = 0i64;
        for output in &psbt.unsigned_tx.output {
            out_amt = out_amt
                .checked_add(sats_i64(output.value)?)
                .ok_or_else(|| "PSBT output amount overflow".to_string())?;
        }
        if out_amt > in_amt {
            return Ok(result);
        }
        let fee = in_amt
            .checked_sub(out_amt)
            .ok_or_else(|| "PSBT fee overflow".to_string())?;
        result["fee"] = json!(sats_to_btc(fee));

        let all_final = !psbt.inputs.is_empty() && psbt.inputs.iter().all(input_is_final);
        if all_final && let Ok(tx) = psbt.clone().extract_tx() {
            let vsize = tx.vsize() as u64;
            result["estimated_vsize"] = json!(vsize);
            if vsize > 0 {
                let feerate_btc_per_kvb = (fee as f64 / vsize as f64) * 1000.0 / SATS_PER_BTC;
                result["estimated_feerate"] = json!(feerate_btc_per_kvb);
            }
        }
    }

    Ok(result)
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use miniscript::bitcoin::absolute::LockTime;
    use miniscript::bitcoin::transaction::Version;
    use miniscript::bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    };

    const PK: &str = "pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
    const PKH: &str = "pkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
    const WPKH: &str = "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";

    fn checksum_of(desc: &str) -> String {
        descriptor_checksum(desc).expect("checksum")
    }

    #[test]
    fn get_descriptor_info_reports_bip380_checksum_and_solvable_pkh() {
        let params = json!([PKH]);
        let result = get_descriptor_info(&params).expect("pkh");
        assert_eq!(result["checksum"], checksum_of(PKH));
        assert_eq!(result["checksum"].as_str().unwrap().len(), 8);
        assert_eq!(result["isrange"], false);
        assert_eq!(result["issolvable"], true);
        assert_eq!(result["hasprivatekeys"], false);
        assert_eq!(result["scripttype"], "P2PKH");
        assert_eq!(result["descriptor"], format!("{PKH}#{}", checksum_of(PKH)));
        assert_eq!(
            result["descriptor"].as_str().unwrap().matches('#').count(),
            1
        );
        assert!(result.get("error").is_none());
    }

    #[test]
    fn get_descriptor_info_returns_canonical_checksum_for_hardened_h() {
        let input = "wpkh([d34db33f/84h/0h/0h]0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
        let result = get_descriptor_info(&json!([input])).expect("84h");
        let descriptor = result["descriptor"].as_str().unwrap();
        assert!(
            Descriptor::<DescriptorPublicKey>::from_str(descriptor).is_ok(),
            "canonical descriptor must reparse: {descriptor}"
        );
        assert_eq!(result["checksum"], "5fp02c75");
        assert!(
            descriptor.ends_with("#n9g43y4k"),
            "canonical checksum must match Display, got {descriptor}"
        );
        assert_eq!(descriptor.matches('#').count(), 1);
    }

    #[test]
    fn get_descriptor_info_accepts_a_multipath_descriptor() {
        let desc = "wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/<0;1>/*)";
        let result = get_descriptor_info(&json!([desc])).expect("multipath");
        assert_eq!(result["isrange"], true);
        assert_eq!(result["issolvable"], true);
        assert_eq!(result["scripttype"], "P2WPKH");
        assert_eq!(
            result["descriptor"],
            format!("{desc}#{}", checksum_of(desc))
        );
        assert_eq!(
            result["descriptor"].as_str().unwrap().matches('#').count(),
            1
        );
    }

    #[test]
    fn get_descriptor_info_marks_wpkh_solvable() {
        let result = get_descriptor_info(&json!([WPKH])).expect("wpkh");
        assert_eq!(result["issolvable"], true);
        assert_eq!(result["scripttype"], "P2WPKH");
        assert_eq!(result["checksum"], checksum_of(WPKH));
    }

    #[test]
    fn get_descriptor_info_detects_ranged_wildcard() {
        let desc = "wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)";
        let result = get_descriptor_info(&json!([desc])).expect("ranged");
        assert_eq!(result["isrange"], true);
        assert_eq!(result["issolvable"], true);
    }

    #[test]
    fn get_descriptor_info_rejects_invalid_and_missing() {
        assert!(get_descriptor_info(&json!(["not_a_descriptor"])).is_err());
        assert!(get_descriptor_info(&json!([])).is_err());
        let parsed = get_descriptor_info(&json!([PK])).expect("pk without checksum still parses");
        assert_eq!(parsed["issolvable"], true);
    }

    #[test]
    fn get_descriptor_info_rejects_raw_addr_and_xprv() {
        assert!(get_descriptor_info(&json!(["raw(51)"])).is_err());
        assert!(
            get_descriptor_info(&json!(["addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)"]))
                .is_err()
        );
        assert!(get_descriptor_info(&json!([
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        ]))
        .is_err());
    }

    #[test]
    fn get_descriptor_info_keeps_a_single_checksum_when_one_is_supplied() {
        let supplied = format!("{PKH}#{}", checksum_of(PKH));
        let result = get_descriptor_info(&json!([supplied])).expect("checksummed pkh");
        assert_eq!(result["descriptor"], format!("{PKH}#{}", checksum_of(PKH)));
        assert_eq!(
            result["descriptor"].as_str().unwrap().matches('#').count(),
            1
        );
    }

    fn unsigned_psbt(with_utxo: bool, signed: bool, finalized: bool) -> String {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).expect("psbt");
        if with_utxo {
            psbt.inputs[0].witness_utxo = Some(TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![
                    0x00, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                ]),
            });
        }
        if signed {
            psbt.inputs[0].partial_sigs.insert(
                bitcoin::PublicKey::from_str(
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                )
                .unwrap(),
                bitcoin::ecdsa::Signature {
                    signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[1u8; 64])
                        .unwrap_or_else(|_| {
                            bitcoin::secp256k1::ecdsa::Signature::from_compact(&[
                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                            ])
                            .expect("compact sig")
                        }),
                    sighash_type: bitcoin::sighash::EcdsaSighashType::All,
                },
            );
        }
        if finalized {
            psbt.inputs[0].final_script_witness =
                Some(Witness::from_slice(&[vec![0x00], vec![0x01]]));
        }
        use base64::{Engine as _, engine::general_purpose};
        general_purpose::STANDARD.encode(psbt.serialize())
    }

    #[test]
    fn analyzepsbt_roles_and_fee_match_core_shape() {
        let unsigned = analyze_psbt(&json!([unsigned_psbt(true, false, false)])).expect("unsigned");
        assert_eq!(unsigned["next"], "signer");
        assert_eq!(unsigned["fee"], 0.0001);
        assert!(unsigned.get("estimated_vsize").is_none());

        let missing = analyze_psbt(&json!([unsigned_psbt(false, false, false)])).expect("no utxo");
        assert_eq!(missing["next"], "updater");
        assert!(missing.get("fee").is_none());

        let signed = analyze_psbt(&json!([unsigned_psbt(true, true, false)])).expect("signed");
        assert_eq!(signed["next"], "finalizer");

        let finalized = analyze_psbt(&json!([unsigned_psbt(true, true, true)])).expect("final");
        assert_eq!(finalized["next"], "extractor");
        assert!(finalized.get("estimated_vsize").is_some());
    }

    #[test]
    fn analyzepsbt_rejects_missing_and_bad_input() {
        assert!(analyze_psbt(&json!([])).is_err());
        assert!(analyze_psbt(&json!(["%%%"])).is_err());
        assert!(analyze_psbt(&json!(["cHNidP8="])).is_err());
    }

    fn encode_psbt(psbt: &Psbt) -> String {
        use base64::{Engine as _, engine::general_purpose};
        general_purpose::STANDARD.encode(psbt.serialize())
    }

    #[test]
    fn analyzepsbt_rejects_a_mismatched_non_witness_utxo() {
        let prev = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let spend = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: prev.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut other = prev.clone();
        other.lock_time = LockTime::from_consensus(1);
        let mut psbt = Psbt::from_unsigned_tx(spend).expect("psbt");
        psbt.inputs[0].non_witness_utxo = Some(other);
        let err = analyze_psbt(&json!([encode_psbt(&psbt)])).unwrap_err();
        assert!(err.contains("non_witness_utxo txid"), "{err}");
    }

    #[test]
    fn analyzepsbt_accepts_a_matching_non_witness_utxo() {
        let prev = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let spend = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: prev.compute_txid(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(spend).expect("psbt");
        psbt.inputs[0].non_witness_utxo = Some(prev);
        let result = analyze_psbt(&json!([encode_psbt(&psbt)])).expect("matching utxo");
        assert_eq!(result["inputs"][0]["has_utxo"], true);
        assert_eq!(result["fee"], 0.0001);
        assert_eq!(result["next"], "signer");
    }

    #[test]
    fn analyzepsbt_rejects_an_amount_above_max_money() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).expect("psbt");
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(Amount::MAX_MONEY.to_sat() + 1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        });
        let err = analyze_psbt(&json!([encode_psbt(&psbt)])).unwrap_err();
        assert!(err.contains("MAX_MONEY"), "{err}");
    }

    #[test]
    fn analyzepsbt_omits_a_negative_fee() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(60_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).expect("psbt");
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        });
        let result = analyze_psbt(&json!([encode_psbt(&psbt)])).expect("output heavy");
        assert!(result.get("fee").is_none());
        assert!(result.get("estimated_feerate").is_none());
    }

    #[test]
    fn analyzepsbt_empty_inputs_need_an_updater() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let psbt = Psbt::from_unsigned_tx(tx).expect("empty inputs");
        let result = analyze_psbt(&json!([encode_psbt(&psbt)])).expect("empty");
        assert_eq!(result["next"], "updater");
        assert!(result.get("estimated_vsize").is_none());
        assert_eq!(result["inputs"].as_array().unwrap().len(), 0);
    }
}
