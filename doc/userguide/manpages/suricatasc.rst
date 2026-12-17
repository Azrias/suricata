Suricata Socket Control
=======================

SYNOPSIS
--------

**suricatasc** [OPTIONS] [SOCKET]

DESCRIPTION
-----------

Suricata socket control tool

SOCKET
------

Optional path to the Suricata UNIX socket or local Windows named pipe.
On Windows, the default is ``\\.\pipe\suricata-command`` and Suricata
must enable the endpoint explicitly in its configuration.

OPTIONS
-------

.. option:: -v, --verbose

   Enable verbose output

.. option:: -c, --command <COMMAND>

   Execute command and return JSON

.. option:: -h, --help

   Print help

COMMANDS
---------

.. include:: ../partials/commands-sc.rst

PCAP MODE COMMANDS
-------------------

These commands are available in the UNIX socket PCAP run mode.

.. include:: ../partials/commands-pcap-sc.rst


BUGS
----

Please visit Suricata's support page for information about submitting
bugs or feature requests.

NOTES
-----

* Suricata Home Page

    https://suricata.io/

* Suricata Support Page

    https://suricata.io/support/
