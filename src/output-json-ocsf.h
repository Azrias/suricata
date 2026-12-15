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
 * version 2 along with this program; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

#ifndef SURICATA_OUTPUT_JSON_OCSF_H
#define SURICATA_OUTPUT_JSON_OCSF_H

#include "output-eve.h"
#include "htp/htp_rs.h"

enum { OCSF_HTTP_CLASS_ID = 4002, OCSF_HTTP_OTHER_ACTIVITY_ID = 99 };

uint32_t OCSFHttpActivityId(const uint8_t *method, size_t len);
void OCSFHttpSetMethod(SCJsonBuilder *js, uint32_t activity_id);
void OCSFHttpSetPath(SCJsonBuilder *js, const uint8_t *path, size_t len);

/* Returns a closed builder owned by the caller, or NULL if there is no event. */
SCJsonBuilder *OCSFHttpBuildEvent(
        const Packet *p, htp_tx_t *tx, uint64_t tx_id, bool request_required);

#endif /* SURICATA_OUTPUT_JSON_OCSF_H */
