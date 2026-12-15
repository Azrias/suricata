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

use super::ntp::NTPTransaction;
use crate::jsonbuilder::{JsonBuilder, JsonError};

fn log(jb: &mut JsonBuilder, tx: &NTPTransaction) -> Result<(), JsonError> {
    jb.open_object("ntp")?;
    jb.set_uint("version", tx.version)?;
    jb.set_uint("mode", tx.mode)?;
    jb.set_uint("stratum", tx.stratum)?;
    jb.set_string(
        "reference_id",
        &format!(
            "{:02x}:{:02x}:{:02x}:{:02x}",
            tx.reference_id[0], tx.reference_id[1], tx.reference_id[2], tx.reference_id[3]
        ),
    )?;
    jb.close()?;
    Ok(())
}

pub(super) unsafe extern "C" fn ntp_log_json(
    tx: *const std::os::raw::c_void, jb: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, NTPTransaction);
    let jb = cast_pointer!(jb, JsonBuilder);
    log(jb, tx).is_ok()
}

#[no_mangle]
pub extern "C" fn SCOcsfNtpActivity(tx: &NTPTransaction) -> u32 {
    u32::from(tx.mode)
}

fn log_ocsf(js: &mut JsonBuilder, tx: &NTPTransaction, tx_id: u64) -> Result<(), JsonError> {
    js.set_string("version", &tx.version.to_string())?;
    let stratum_id = match tx.stratum {
        0 | 1 | 16 => tx.stratum,
        2..=15 => 2,
        _ => 17,
    };
    js.set_uint("stratum_id", u64::from(stratum_id))?;
    js.open_object("unmapped")?
        .set_uint("tx_id", tx_id)?
        .set_uint("ntp_stratum", u64::from(tx.stratum))?
        .set_string(
            "ntp_reference_id",
            &format!(
                "{:02x}:{:02x}:{:02x}:{:02x}",
                tx.reference_id[0], tx.reference_id[1], tx.reference_id[2], tx.reference_id[3]
            ),
        )?
        .close()?;
    Ok(())
}

#[no_mangle]
pub extern "C" fn SCOcsfNtpLogJson(tx: &NTPTransaction, js: &mut JsonBuilder, tx_id: u64) -> bool {
    log_ocsf(js, tx, tx_id).is_ok()
}
