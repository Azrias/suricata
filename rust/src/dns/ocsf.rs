/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

use super::dns::{DNSAnswerEntry, DNSMessage, DNSName, DNSRData, DNSTransaction};
use super::log::{dns_print_addr, dns_rrtype_string};
use crate::jsonbuilder::{JsonBuilder, JsonError};
use std::fmt::Write as _;

const DNS_ACTIVITY: u32 = 4003;
const DNS_ZONE_TRANSFER_ACTIVITY: u32 = 4015;
const QUERY: u32 = 1;
const RESPONSE: u32 = 2;
const NOTIFY: u32 = 3;
const TYPE_IXFR: u16 = 251;
const TYPE_AXFR: u16 = 252;
const OPCODE_NOTIFY: u16 = 4;

fn message(tx: &DNSTransaction) -> Option<(&DNSMessage, bool)> {
    tx.request
        .as_ref()
        .map(|message| (message, false))
        .or_else(|| tx.response.as_ref().map(|message| (message, true)))
}

fn opcode(message: &DNSMessage) -> u16 {
    (message.header.flags >> 11) & 0xf
}

fn name(name: &DNSName) -> &[u8] {
    if name.value.is_empty() {
        b"."
    } else {
        &name.value
    }
}

fn rrtype(rrtype: u16) -> String {
    match rrtype {
        TYPE_IXFR => "IXFR".to_string(),
        TYPE_AXFR => "AXFR".to_string(),
        _ => dns_rrtype_string(rrtype),
    }
}

fn rrclass(rrclass: u16, mdns: bool) -> String {
    let rrclass = if mdns { rrclass & 0x7fff } else { rrclass };
    match rrclass {
        1 => "IN".to_string(),
        2 => "CS".to_string(),
        3 => "CH".to_string(),
        4 => "HS".to_string(),
        254 => "NONE".to_string(),
        255 => "ANY".to_string(),
        _ => format!("CLASS{rrclass}"),
    }
}

fn record_data(data: &DNSRData) -> Option<Vec<u8>> {
    let text = match data {
        DNSRData::A(addr) | DNSRData::AAAA(addr) => dns_print_addr(addr),
        DNSRData::CNAME(host) | DNSRData::PTR(host) | DNSRData::MX(host) | DNSRData::NS(host) => {
            return Some(name(host).to_vec());
        }
        DNSRData::TXT(parts) => {
            let mut text = Vec::new();
            for part in parts {
                if !text.is_empty() {
                    text.push(b' ');
                }
                text.push(b'"');
                for &byte in part {
                    if byte == b'"' || byte == b'\\' {
                        text.push(b'\\');
                    }
                    text.push(byte);
                }
                text.push(b'"');
            }
            return Some(text);
        }
        DNSRData::SOA(soa) => {
            let mut text = name(&soa.mname).to_vec();
            text.push(b' ');
            text.extend_from_slice(name(&soa.rname));
            text.extend_from_slice(
                format!(
                    " {} {} {} {} {}",
                    soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum
                )
                .as_bytes(),
            );
            return Some(text);
        }
        DNSRData::SRV(srv) => {
            let mut text = format!("{} {} {} ", srv.priority, srv.weight, srv.port).into_bytes();
            text.extend_from_slice(name(&srv.target));
            return Some(text);
        }
        DNSRData::SSHFP(sshfp) => {
            let mut text = format!("{} {} ", sshfp.algo, sshfp.fp_type);
            for byte in &sshfp.fingerprint {
                let _ = write!(text, "{byte:02x}");
            }
            text
        }
        DNSRData::NULL(bytes) | DNSRData::Unknown(bytes) => {
            let mut text = format!("\\# {}", bytes.len());
            if !bytes.is_empty() {
                text.push(' ');
                for byte in bytes {
                    let _ = write!(text, "{byte:02x}");
                }
            }
            text
        }
        DNSRData::OPT(_) => return None,
    };
    Some(text.into_bytes())
}

fn add_records(
    js: &mut JsonBuilder, key: &str, records: &[DNSAnswerEntry], mdns: bool,
) -> Result<(), JsonError> {
    let mut started = false;
    for record in records {
        if let Some(data) = record_data(&record.data) {
            if !started {
                js.open_array(key)?;
                started = true;
            }
            js.start_object()?
                .set_string_from_bytes("hostname", name(&record.name))?
                .set_string("class", &rrclass(record.rrclass, mdns))?
                .set_string("type", &rrtype(record.rrtype))?
                .set_uint("ttl", u64::from(record.ttl))?
                .set_string_from_bytes("rdata", &data)?
                .close()?;
        }
    }
    if started {
        js.close()?;
    }
    Ok(())
}

fn rcode(message: &DNSMessage) -> u64 {
    let extended = message
        .additionals
        .iter()
        .find(|record| matches!(record.data, DNSRData::OPT(_)))
        .map_or(0, |record| (record.ttl >> 24) as u16);
    let code = (extended << 4) | (message.header.flags & 0xf);
    match code {
        0..=11 | 16..=23 => u64::from(code),
        3841..=4095 => 25,
        _ => 24,
    }
}

fn add_flags(
    js: &mut JsonBuilder, flags: u16, response: bool, llmnr: bool,
) -> Result<(), JsonError> {
    // LLMNR reuses AA and RD for different meanings.
    let masks = if llmnr {
        0x0200
    } else if response {
        0x07b0
    } else {
        0x0110
    };
    if flags & masks == 0 {
        return Ok(());
    }
    js.open_array("flag_ids")?;
    for (index, flag) in [0x0400, 0x0200, 0x0100, 0x0080, 0x0020, 0x0010]
        .iter()
        .enumerate()
    {
        if flags & masks & flag != 0 {
            js.append_uint(index as u64 + 1)?;
        }
    }
    js.close()?;
    Ok(())
}

fn add_dns_activity(
    js: &mut JsonBuilder, message: &DNSMessage, response: bool, mdns: bool, llmnr: bool,
) -> Result<(), JsonError> {
    if let Some(query) = message.queries.first() {
        js.open_object("query")?
            .set_string_from_bytes("hostname", name(&query.name))?
            .set_string("class", &rrclass(query.rrclass, mdns))?
            .set_string("type", &rrtype(query.rrtype))?
            .close()?;
    }
    let opcode = opcode(message);
    if opcode <= 6 {
        js.set_uint("opcode_id", u64::from(opcode))?;
    } else {
        js.set_uint("opcode_id", 99u8)?;
        js.set_string("opcode", &opcode.to_string())?;
    }
    add_flags(js, message.header.flags, response, llmnr)?;
    if response {
        add_records(js, "answers", &message.answers, mdns)?;
    }
    Ok(())
}

fn add_zone_activity(
    js: &mut JsonBuilder, message: &DNSMessage, activity: u32,
) -> Result<(), JsonError> {
    if let Some(query) = message.queries.first() {
        js.set_string_from_bytes("dns_zone", name(&query.name))?;
        match query.rrtype {
            TYPE_AXFR => {
                js.set_uint("transfer_type_id", 1u8)?;
            }
            TYPE_IXFR if activity == QUERY => {
                js.set_uint("transfer_type_id", 2u8)?;
            }
            // The server can answer IXFR with a full transfer, and a single
            // response segment cannot establish which transfer was delivered.
            TYPE_IXFR => {
                js.set_uint("transfer_type_id", 0u8)?;
            }
            _ => {}
        }
    }
    if activity == RESPONSE {
        js.set_uint("num_records", u64::from(message.header.answer_rr))?;
        add_records(js, "records", &message.answers, false)?;
    }
    let records = if activity == QUERY {
        &message.authorities
    } else {
        &message.answers
    };
    if let Some(soa) = records.iter().find_map(|record| {
        if let DNSRData::SOA(soa) = &record.data {
            Some(soa)
        } else {
            None
        }
    }) {
        js.open_object("soa")?
            .set_string_from_bytes("primary_server", name(&soa.mname))?
            .set_string_from_bytes("responsible_party", name(&soa.rname))?
            .set_uint("sequence_number", u64::from(soa.serial))?
            .close()?;
    }
    if activity == NOTIFY {
        js.set_uint("status_id", if rcode(message) == 0 { 1u8 } else { 2u8 })?;
    }
    Ok(())
}

/// Return the OCSF class and activity packed using the OCSF type UID formula.
#[no_mangle]
pub extern "C" fn SCOcsfDnsTypeUid(tx: &DNSTransaction, supports_zone: bool) -> u32 {
    let Some((message, response)) = message(tx) else {
        return 0;
    };
    if supports_zone && response && opcode(message) == OPCODE_NOTIFY {
        return DNS_ZONE_TRANSFER_ACTIVITY * 100 + NOTIFY;
    }
    let class = if supports_zone
        && message
            .queries
            .first()
            .is_some_and(|query| matches!(query.rrtype, TYPE_IXFR | TYPE_AXFR))
    {
        DNS_ZONE_TRANSFER_ACTIVITY
    } else {
        DNS_ACTIVITY
    };
    class * 100 + if response { RESPONSE } else { QUERY }
}

fn log(
    tx: &DNSTransaction, js: &mut JsonBuilder, type_uid: u32, mdns: bool, llmnr: bool, tx_id: u64,
) -> Result<(), JsonError> {
    let Some((message, response)) = message(tx) else {
        return Ok(());
    };
    js.set_uint("transaction_id", u64::from(message.header.tx_id))?;
    if response && !llmnr {
        js.set_uint("rcode_id", rcode(message))?;
    }
    if type_uid / 100 == DNS_ZONE_TRANSFER_ACTIVITY {
        add_zone_activity(js, message, type_uid % 100)?;
    } else {
        add_dns_activity(js, message, response, mdns, llmnr)?;
    }
    js.open_object("unmapped")?
        .set_uint("tx_id", tx_id)?
        .close()?;
    Ok(())
}

#[no_mangle]
pub extern "C" fn SCOcsfDnsLogJson(
    tx: &DNSTransaction, js: &mut JsonBuilder, type_uid: u32, mdns: bool, llmnr: bool, tx_id: u64,
) -> bool {
    log(tx, js, type_uid, mdns, llmnr, tx_id).is_ok()
}
