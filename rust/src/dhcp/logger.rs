/* Copyright (C) 2018 Open Information Security Foundation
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

use std;
use std::ffi::{c_char, CStr};
use std::net::Ipv4Addr;

use crate::dhcp::dhcp::*;
use crate::dhcp::parser::{DHCPOptGeneric, DHCPOptionWrapper};
use crate::dns::log::dns_print_addr;
use crate::jsonbuilder::{JsonBuilder, JsonError};

fn get_type(tx: &DHCPTransaction) -> Option<u8> {
    let options = &tx.message.options;
    for option in options {
        let code = option.code;
        #[allow(clippy::single_match)]
        match &option.option {
            DHCPOptionWrapper::Generic(option) =>
            {
                #[allow(clippy::single_match)]
                match code {
                    DHCP_OPT_TYPE if !option.data.is_empty() => {
                        return Some(option.data[0]);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    return None;
}

fn do_log(extended: bool, tx: &DHCPTransaction) -> bool {
    if !extended {
        return matches!(get_type(tx), Some(DHCP_TYPE_ACK));
    }
    return true;
}

fn log(extended: bool, tx: &DHCPTransaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    let header = &tx.message.header;
    let options = &tx.message.options;

    js.open_object("dhcp")?;

    match header.opcode {
        BOOTP_REQUEST => {
            js.set_string("type", "request")?;
        }
        BOOTP_REPLY => {
            js.set_string("type", "reply")?;
        }
        _ => {
            js.set_string("type", "<unknown>")?;
        }
    }

    js.set_uint("id", header.txid as u64)?;
    js.set_string("client_mac", &format_addr_hex(&header.clienthw))?;
    js.set_string("assigned_ip", &dns_print_addr(&header.yourip))?;

    if extended {
        js.set_string("client_ip", &dns_print_addr(&header.clientip))?;
        if header.opcode == BOOTP_REPLY {
            js.set_string("relay_ip", &dns_print_addr(&header.giaddr))?;
            js.set_string("next_server_ip", &dns_print_addr(&header.serverip))?;
        }
    }

    for option in options {
        let code = option.code;
        match option.option {
            DHCPOptionWrapper::ClientId(ref clientid) => {
                js.set_string("client_id", &format_addr_hex(&clientid.data))?;
            }
            DHCPOptionWrapper::TimeValue(ref time_value) => match code {
                DHCP_OPT_ADDRESS_TIME if extended => {
                    js.set_uint("lease_time", time_value.seconds as u64)?;
                }
                DHCP_OPT_REBINDING_TIME if extended => {
                    js.set_uint("rebinding_time", time_value.seconds as u64)?;
                }
                DHCP_OPT_RENEWAL_TIME => {
                    js.set_uint("renewal_time", time_value.seconds as u64)?;
                }
                _ => {}
            },
            DHCPOptionWrapper::Generic(ref option) => match code {
                DHCP_OPT_SUBNET_MASK if extended => {
                    js.set_string("subnet_mask", &dns_print_addr(&option.data))?;
                }
                DHCP_OPT_HOSTNAME if !option.data.is_empty() => {
                    js.set_string_from_bytes("hostname", &option.data)?;
                }
                DHCP_OPT_TYPE => {
                    log_opt_type(js, option)?;
                }
                DHCP_OPT_REQUESTED_IP if extended => {
                    js.set_string("requested_ip", &dns_print_addr(&option.data))?;
                }
                DHCP_OPT_PARAMETER_LIST if extended => {
                    log_opt_parameters(js, option)?;
                }
                DHCP_OPT_DNS_SERVER if extended => {
                    log_opt_dns_server(js, option)?;
                }
                DHCP_OPT_ROUTERS if extended => {
                    log_opt_routers(js, option)?;
                }
                DHCP_OPT_VENDOR_CLASS_ID if extended && !option.data.is_empty() => {
                    js.set_string_from_bytes("vendor_class_identifier", &option.data)?;
                }
                _ => {}
            },
            _ => {}
        }
    }

    js.close()?;

    return Ok(());
}

fn log_opt_type(js: &mut JsonBuilder, option: &DHCPOptGeneric) -> Result<(), JsonError> {
    if !option.data.is_empty() {
        let dhcp_type = match option.data[0] {
            DHCP_TYPE_DISCOVER => "discover",
            DHCP_TYPE_OFFER => "offer",
            DHCP_TYPE_REQUEST => "request",
            DHCP_TYPE_DECLINE => "decline",
            DHCP_TYPE_ACK => "ack",
            DHCP_TYPE_NAK => "nak",
            DHCP_TYPE_RELEASE => "release",
            DHCP_TYPE_INFORM => "inform",
            _ => "unknown",
        };
        js.set_string("dhcp_type", dhcp_type)?;
    }
    Ok(())
}

fn log_opt_parameters(js: &mut JsonBuilder, option: &DHCPOptGeneric) -> Result<(), JsonError> {
    js.open_array("params")?;
    for i in &option.data {
        let param = match *i {
            DHCP_PARAM_SUBNET_MASK => "subnet_mask",
            DHCP_PARAM_ROUTER => "router",
            DHCP_PARAM_DNS_SERVER => "dns_server",
            DHCP_PARAM_DOMAIN => "domain",
            DHCP_PARAM_ARP_TIMEOUT => "arp_timeout",
            DHCP_PARAM_NTP_SERVER => "ntp_server",
            DHCP_PARAM_TFTP_SERVER_NAME => "tftp_server_name",
            DHCP_PARAM_TFTP_SERVER_IP => "tftp_server_ip",
            _ => "",
        };
        if !param.is_empty() {
            js.append_string(param)?;
        }
    }
    js.close()?;
    Ok(())
}

fn log_opt_dns_server(js: &mut JsonBuilder, option: &DHCPOptGeneric) -> Result<(), JsonError> {
    js.open_array("dns_servers")?;
    for i in 0..(option.data.len() / 4) {
        let val = dns_print_addr(&option.data[(i * 4)..(i * 4) + 4]);
        js.append_string(&val)?;
    }
    js.close()?;
    Ok(())
}

fn log_opt_routers(js: &mut JsonBuilder, option: &DHCPOptGeneric) -> Result<(), JsonError> {
    js.open_array("routers")?;
    for i in 0..(option.data.len() / 4) {
        let val = dns_print_addr(&option.data[(i * 4)..(i * 4) + 4]);
        js.append_string(&val)?;
    }
    js.close()?;
    Ok(())
}

fn format_addr_hex(input: &[u8]) -> String {
    let parts: Vec<String> = input.iter().map(|b| format!("{:02x}", b)).collect();
    return parts.join(":");
}

#[no_mangle]
pub unsafe extern "C" fn SCDhcpLoggerLog(
    extended: bool, tx: *mut std::os::raw::c_void, js: &mut JsonBuilder,
) -> bool {
    let tx = cast_pointer!(tx, DHCPTransaction);
    log(extended, tx, js).is_ok()
}

#[no_mangle]
pub unsafe extern "C" fn SCDhcpLoggerDoLog(extended: bool, tx: *mut std::os::raw::c_void) -> bool {
    let tx = cast_pointer!(tx, DHCPTransaction);
    do_log(extended, tx)
}

#[no_mangle]
pub unsafe extern "C" fn SCDhcpLogJson(
    tx: *mut std::os::raw::c_void, js: &mut JsonBuilder,
) -> bool {
    let tx = cast_pointer!(tx, DHCPTransaction);
    log(true, tx, js).is_ok()
}

#[no_mangle]
pub extern "C" fn SCOcsfDhcpActivity(tx: &DHCPTransaction) -> u32 {
    match get_type(tx) {
        Some(code @ DHCP_TYPE_DISCOVER..=DHCP_TYPE_INFORM) => u32::from(code),
        Some(_) => 99,
        None => 0,
    }
}

fn dhcp_ip(bytes: &[u8]) -> Option<Ipv4Addr> {
    let bytes: [u8; 4] = bytes.try_into().ok()?;
    let ip = Ipv4Addr::from(bytes);
    (!ip.is_unspecified() && !ip.is_broadcast()).then_some(ip)
}

fn dhcp_option_data(tx: &DHCPTransaction, code: u8) -> Option<&[u8]> {
    tx.message.options.iter().find_map(|option| {
        if option.code == code {
            if let DHCPOptionWrapper::Generic(ref generic) = option.option {
                return Some(generic.data.as_slice());
            }
        }
        None
    })
}

fn log_ocsf(
    tx: &DHCPTransaction, js: &mut JsonBuilder, packet_src: Option<Ipv4Addr>,
    packet_dst: Option<Ipv4Addr>, tx_id: u64,
) -> Result<bool, JsonError> {
    const SERVER_IDENTIFIER_OPTION: u8 = 54;
    let Some(message_type) = get_type(tx) else {
        return Ok(false);
    };
    let header = &tx.message.header;
    let (packet_client, packet_server) = if header.opcode == BOOTP_REPLY {
        (packet_dst, packet_src)
    } else {
        (packet_src, packet_dst)
    };
    let client_ip = dhcp_ip(&header.yourip)
        .or_else(|| dhcp_ip(&header.clientip))
        .or_else(|| {
            // In a relayed exchange, the immediate packet endpoint is the relay.
            if dhcp_ip(&header.giaddr).is_none() {
                packet_client
            } else {
                None
            }
        });
    let server_ip = dhcp_option_data(tx, SERVER_IDENTIFIER_OPTION)
        .and_then(dhcp_ip)
        .or_else(|| {
            if dhcp_ip(&header.giaddr).is_none() {
                packet_server
            } else {
                None
            }
        });
    let mac = (header.htype == 1
        && header.clienthw.len() == 6
        && header.clienthw.iter().any(|&byte| byte != 0))
    .then(|| format_addr_hex(&header.clienthw));
    let hostname = dhcp_option_data(tx, DHCP_OPT_HOSTNAME).filter(|name| !name.is_empty());
    if client_ip.is_none() && mac.is_none() && hostname.is_none() && server_ip.is_none() {
        return Ok(false);
    }
    if client_ip.is_some() || mac.is_some() || hostname.is_some() {
        js.open_object("src_endpoint")?;
        if let Some(ip) = client_ip {
            js.set_string("ip", &ip.to_string())?;
        }
        if let Some(mac) = mac {
            js.set_string("mac", &mac)?;
        }
        if let Some(hostname) = hostname {
            js.set_string_from_bytes("hostname", hostname)?;
        }
        js.close()?;
    }
    if let Some(ip) = server_ip {
        js.open_object("dst_endpoint")?
            .set_string("ip", &ip.to_string())?
            .close()?;
    }
    if let Some(relay) = dhcp_ip(&header.giaddr) {
        js.open_object("relay")?
            .set_string("ip", &relay.to_string())?
            .close()?;
    }
    js.set_string("transaction_uid", &header.txid.to_string())?;
    if !(DHCP_TYPE_DISCOVER..=DHCP_TYPE_INFORM).contains(&message_type) {
        js.set_string(
            "activity_name",
            &format!("DHCP message type {message_type}"),
        )?;
    }
    if message_type == DHCP_TYPE_REQUEST {
        js.set_bool("is_renewal", dhcp_ip(&header.clientip).is_some())?;
    }
    if let Some(lease) = tx.message.options.iter().find_map(|option| {
        if option.code == DHCP_OPT_ADDRESS_TIME {
            if let DHCPOptionWrapper::TimeValue(ref value) = option.option {
                return Some(value.seconds);
            }
        }
        None
    }) {
        js.set_uint("lease_dur", u64::from(lease))?;
    }
    js.open_object("unmapped")?
        .set_uint("tx_id", tx_id)?
        .close()?;
    Ok(true)
}

unsafe fn dhcp_packet_ip(address: *const c_char) -> Option<Ipv4Addr> {
    // The logger wrapper provides a terminated address from a packet or an empty string.
    let ip = unsafe { CStr::from_ptr(address) }
        .to_str()
        .ok()?
        .parse::<Ipv4Addr>()
        .ok()?;
    (!ip.is_unspecified() && !ip.is_broadcast()).then_some(ip)
}

#[no_mangle]
pub unsafe extern "C" fn SCOcsfDhcpLogJson(
    tx: &DHCPTransaction, js: &mut JsonBuilder, packet_src: *const c_char,
    packet_dst: *const c_char, tx_id: u64,
) -> bool {
    log_ocsf(
        tx,
        js,
        unsafe { dhcp_packet_ip(packet_src) },
        unsafe { dhcp_packet_ip(packet_dst) },
        tx_id,
    )
    .unwrap_or(false)
}
