use super::*;
use serde_json::json;
use std::cell::RefCell;
use wire::{
    resp_get_status::State, wi_fi_config_payload::Payload as C, wi_fi_scan_payload::Payload as S,
};
use zeroize::Zeroize;
thread_local! {static IO:RefCell<[u8;4096]>=const{RefCell::new([0;4096])};static SDK:RefCell<Client>=RefCell::new(Client::default());}
#[unsafe(no_mangle)]
pub extern "C" fn buffer() -> *mut u8 {
    IO.with(|b| b.borrow_mut().as_mut_ptr())
}
fn pair(data: &[u8]) -> Result<(&[u8], &[u8])> {
    let (&n, x) = data.split_first().ok_or(Error::Input)?;
    x.split_at_checked(n as usize).ok_or(Error::Input)
}
fn dispatch(c: &mut Client, op: u32, x: &[u8]) -> Result<Vec<u8>> {
    let scan = |msg, p| {
        WiFiScanPayload {
            msg,
            status: 0,
            payload: Some(p),
        }
        .encode_to_vec()
    };
    let cfg = |msg, p| {
        WiFiConfigPayload {
            msg,
            payload: Some(p),
        }
        .encode_to_vec()
    };
    match op {
        0 => {
            *c = Client::default();
            Ok(vec![])
        }
        1 if x.len() > 32 => {
            let (u, p) = pair(&x[32..])?;
            c.start(u, p, &x[..32])
        }
        2 => c.challenge(x),
        3 => c.finish(x).map(|_| vec![]),
        10 => c.seal(&scan(
            0,
            S::CmdScanStart(CmdScanStart {
                // ESP-IDF 5.5.1 grouped scans iterate only channels 1..13.
                group_channels: 0,
                period_ms: 120,
                ..Default::default()
            }),
        )),
        12 => c.seal(&scan(2, S::CmdScanStatus(CmdScanStatus {}))),
        14 if x.len() == 2 => c.seal(&scan(
            4,
            S::CmdScanResult(CmdScanResult {
                start_index: u16::from_le_bytes([x[0], x[1]]) as u32,
                count: 1,
            }),
        )),
        20 => c.seal(&cfg(0, C::CmdGetStatus(CmdGetStatus {}))),
        22 => {
            let (ssid, p) = pair(x)?;
            if ssid.is_empty()
                || ssid.len() > 32
                || p.len() > 63
                || p.contains(&0)
                || ssid.contains(&0)
            {
                return Err(Error::Input);
            }
            let mut payload = WiFiConfigPayload {
                msg: 2,
                payload: Some(C::CmdSetConfig(CmdSetConfig {
                    ssid: ssid.to_vec(),
                    passphrase: p.to_vec(),
                    ..Default::default()
                })),
            };
            let raw = Zeroizing::new(payload.encode_to_vec());
            if let Some(C::CmdSetConfig(a)) = &mut payload.payload {
                a.passphrase.zeroize()
            }
            c.seal(&raw)
        }
        24 => c.seal(&cfg(4, C::CmdApplyConfig(CmdApplyConfig {}))),
        11 | 13 | 15 => {
            let raw = c.open(x)?;
            let r = WiFiScanPayload::decode(raw.as_slice()).map_err(|_| Error::Frame)?;
            if r.status != 0 || r.msg != op as i32 - 10 {
                return Err(Error::Frame);
            }
            let result=match (op,r.payload){(11,Some(S::RespScanStart(_)))=>json!(true),(13,Some(S::RespScanStatus(v)))=>json!({"done":v.scan_finished,"count":v.result_count}),(15,Some(S::RespScanResult(v)))=>json!(v.entries.iter().map(|a|json!({"ssid":a.ssid,"rssi":a.rssi,"channel":a.channel,"auth":a.auth})).collect::<Vec<_>>()),_=>return Err(Error::Frame)};
            Ok(result.to_string().into_bytes())
        }
        21 | 23 | 25 => {
            let raw = c.open(x)?;
            let r = WiFiConfigPayload::decode(raw.as_slice()).map_err(|_| Error::Frame)?;
            if r.msg != op as i32 - 20 {
                return Err(Error::Frame);
            }
            let result = match (op, r.payload) {
                (23, Some(C::RespSetConfig(v))) if v.status == 0 => json!(true),
                (25, Some(C::RespApplyConfig(v))) if v.status == 0 => json!(true),
                (21, Some(C::RespGetStatus(v))) if v.status == 0 => {
                    let mut obj = json!({"state":v.sta_state});
                    match v.state {
                        Some(State::Connected(t)) => obj["ip"] = json!(t.ip4_addr),
                        Some(State::FailReason(t)) => obj["reason"] = json!(t),
                        Some(State::AttemptFailed(t)) => obj["remaining"] = json!(t.attempts_remaining),
                        None => (),
                    }
                    obj
                }
                _ => return Err(Error::Frame),
            };
            Ok(result.to_string().into_bytes())
        }
        _ => Err(Error::Input),
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn run(op: u32, len: usize) -> i32 {
    SDK.with(|sdk| {
        IO.with(|io| {
            let mut c = sdk.borrow_mut();
            let mut b = io.borrow_mut();
            let r = b
                .get(..len)
                .ok_or(Error::Input)
                .and_then(|x| dispatch(&mut c, op, x));
            b.zeroize();
            match r {
                Ok(v) if v.len() <= b.len() => {
                    b[..v.len()].copy_from_slice(&v);
                    v.len() as i32
                }
                err => {
                    *c = Client::default();
                    -(err.err().unwrap_or(Error::Input) as i32)
                }
            }
        })
    })
}
