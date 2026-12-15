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

#include "suricata-common.h"
#include "decode.h"
#include "detect.h"
#include "output-json.h"
#include "output-ocsf.h"
#include "output-ocsf-dns.h"

static SCJsonBuilder *FinishEvent(SCJsonBuilder *event, bool fields_written)
{
    if (!fields_written || !SCJbClose(event)) {
        SCJbFree(event);
        return NULL;
    }
    return event;
}

static SCJsonBuilder *SCOcsfDnsEvent(const Packet *p, void *tx, uint64_t tx_id,
        const char *protocol, bool mdns, bool llmnr, enum SCOutputJsonLogDirection direction)
{
    if (tx == NULL)
        return NULL;
    const uint32_t type_uid = SCOcsfDnsTypeUid(tx, !mdns && !llmnr);
    if (type_uid == 0)
        return NULL;
    const uint32_t activity_id = type_uid % 100;
    if (direction == LOG_DIR_PACKET && PacketGetIPProto(p) == IPPROTO_TCP) {
        /* TCP reassembly can deliver a DNS message on a peer's ACK. */
        direction = activity_id == 1 ? LOG_DIR_FLOW_TOSERVER : LOG_DIR_FLOW_TOCLIENT;
    }
    SCJsonBuilder *event =
            OCSFBuildNetworkEvent(p, direction, protocol, type_uid / 100, activity_id);
    if (event == NULL)
        return NULL;
    return FinishEvent(event, SCOcsfDnsLogJson(tx, event, type_uid, mdns, llmnr, tx_id));
}

static SCJsonBuilder *SCOcsfDoh2Event(const Packet *p, void *tx, uint64_t tx_id, uint8_t flow_direction,
        enum SCOutputJsonLogDirection direction)
{
    void *inner = DetectGetInnerTx(tx, ALPROTO_DOH2, ALPROTO_DOH2, flow_direction);
    return SCOcsfDnsEvent(p, inner, tx_id, "doh2", false, false, direction);
}

SCJsonBuilder *OCSFDnsBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    return SCOcsfDnsEvent(p, tx, tx_id, "dns", false, false, LOG_DIR_PACKET);
}

SCJsonBuilder *OCSFMdnsBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    return SCOcsfDnsEvent(p, tx, tx_id, "mdns", true, false, LOG_DIR_PACKET);
}

SCJsonBuilder *OCSFLLmnrBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    return SCOcsfDnsEvent(p, tx, tx_id, "llmnr", false, true, LOG_DIR_PACKET);
}

SCJsonBuilder *OCSFDoh2QueryBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    return SCOcsfDoh2Event(p, tx, tx_id, STREAM_TOSERVER, LOG_DIR_FLOW_TOSERVER);
}

SCJsonBuilder *OCSFDoh2ResponseBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    return SCOcsfDoh2Event(p, tx, tx_id, STREAM_TOCLIENT, LOG_DIR_FLOW_TOCLIENT);
}

SCJsonBuilder *OCSFDhcpBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    const uint32_t activity_id = SCOcsfDhcpActivity(tx);
    SCJsonBuilder *event = OCSFBuildEvent(p, 4004, activity_id);
    if (event == NULL)
        return NULL;
    OCSFAddNetworkInfo(event, p, "dhcp");
    JsonAddrInfo addr = json_addr_info_zero;
    OutputJsonCommonSettings settings = { 0 };
    JsonAddrInfoInit(p, LOG_DIR_PACKET, &addr, &settings);
    return FinishEvent(event, SCOcsfDhcpLogJson(tx, event, addr.src_ip, addr.dst_ip, tx_id));
}

SCJsonBuilder *OCSFNtpBuildEvent(const Packet *p, void *state, void *tx, uint64_t tx_id)
{
    SCJsonBuilder *event = OCSFBuildNetworkEvent(p, LOG_DIR_PACKET, "ntp", 4013, SCOcsfNtpActivity(tx));
    if (event == NULL)
        return NULL;
    return FinishEvent(event, SCOcsfNtpLogJson(tx, event, tx_id));
}
