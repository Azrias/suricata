OCSF Output
===========

Suricata can emit protocol activity events in `OCSF 1.10.0`_. The output is
disabled by default. To enable it, edit the ``ocsf-log`` entry under
``outputs`` in ``suricata.yaml``:

.. code-block:: yaml

   outputs:
     - ocsf-log:
         enabled: yes
         filename: ocsf.json

Suricata writes one JSON event per line to a regular file. Relative filenames
are resolved against the Suricata log directory. The default filename is
``ocsf.json``. You can enable EVE and OCSF together by keeping both entries
under ``outputs`` and giving them different filenames. OCSF output works
independently of EVE and uses the enabled app-layer parsers.

Supported classes
-----------------

.. list-table::
   :header-rows: 1

   * - Observed protocol
     - OCSF class
     - Mapped fields
   * - HTTP/1 and HTTP/2
     - HTTP Activity (4002)
     - Request method, version, URL, user agent, and referrer. Response code
       and media type when available.
   * - DNS over UDP or TCP, mDNS, LLMNR, and cleartext DNS over HTTP/2
     - DNS Activity (4003)
     - Transaction ID, query name, record class and type, response code, flags,
       and answer records when available.
   * - DHCPv4
     - DHCP Activity (4004)
     - Message type, transaction ID, observed client and server identifiers,
       relay, and lease duration.
   * - RDP
     - RDP Activity (4005)
     - Connection negotiation and available client or server details.
   * - SMB
     - SMB Activity (4006)
     - Command, dialect, status, share, and file information when available.
   * - SSH
     - SSH Activity (4007)
     - Observed handshake details, including protocol versions and software
       identifiers when available.
   * - FTP control and data connections
     - FTP Activity (4008)
     - Command, response codes, and file information when available.
   * - SMTP
     - Email Activity (4009)
     - Envelope and message addresses, subject, attachment names, and
       embedded URLs when available.
   * - NTP
     - NTP Activity (4013)
     - Protocol version, mode, stratum, and reference identifier.
   * - DNS zone transfers
     - DNS Zone Transfer Activity (4015)
     - Zone name, transfer type when known, response code, and parsed records
       for identifiable AXFR and IXFR messages. NOTIFY acknowledgements carry
       the observed outcome.

``unmapped.tx_id`` records the Suricata transaction number. Events with a
``connection_info`` object include the flow ID as a decimal string in ``uid``
when available. A DNS over HTTP/2 stream can produce both HTTP Activity and
DNS Activity records. Protocols outside the table continue to use their
configured EVE output.

Local HTTP Server
-----------------

Set ``http-server-only: yes`` under ``ocsf-log`` to record HTTP
Activity events for requests sent by another machine to the machine running
Suricata. Requests between processes on the same machine are excluded.
The output includes HTTP/1.x and cleartext HTTP/2 requests and uses
the same transaction timing as EVE. Response fields are included when
available. For DNS over HTTP/2, this mode emits the HTTP Activity event.

On Windows, run Suricata in WinDivert network mode. Suricata uses the
WinDivert direction and loopback flags. On Linux, queue traffic at the
Netfilter ``INPUT`` and ``OUTPUT`` hooks so Suricata can inspect both sides
of each connection. Suricata uses the input interface to identify loopback
traffic.

For PCAP replay, set ``http-pcap-server-ip`` to the captured server's IPv4
or IPv6 address. Replay excludes loopback addresses and requests whose client
and server IP addresses are identical. A plain PCAP cannot identify a request
between two different addresses assigned to the same machine. These settings
work with ``HOME_NET: any`` and ``EXTERNAL_NET: any``.

HTTP Field Mapping
------------------

* The event timestamp becomes ``time`` in Unix epoch milliseconds. The client
  and server addresses and ports become ``src_endpoint`` and ``dst_endpoint``.
  ``connection_info`` records TCP, the IP version when available, and the EVE
  flow ID as a decimal string in ``uid``. ``unmapped.tx_id`` holds the
  transaction number within that flow.
* An observed request contributes its HTTP method and version, request URL,
  user agent, and referrer when available. An origin-form target is split into
  its path and query. An HTTP/1 absolute URL also supplies ``url_string``. Targets
  that cannot populate the URL object are retained in
  ``unmapped.http_request_target``.
* The request method determines ``activity_id`` and ``type_uid``. A missing
  method uses the Unknown activity. A method outside the schema enumeration
  uses the Other activity and is preserved in ``activity_name``.
* A response with a numeric status contributes its status code, reason phrase,
  and media type when available. A nonnumeric status token can be retained in
  ``unmapped.http_status_string`` when there is an observed request.

An event needs an observed request or a response with a numeric status code.
Unavailable optional fields are omitted. The mapping also omits custom
headers, X-Forwarded-For overrides, redirect targets, EVE body length, and
capture-only metadata such as the PCAP filename and packet number.

.. _OCSF 1.10.0: https://github.com/ocsf/ocsf-schema/releases/tag/1.10
