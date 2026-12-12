# Textbook-aligned common-port reference

## Purpose

The scan-details page includes short explanations for the six common port numbers named in *DR. Nesma's Network Security*, Chapter 3, Case Project 3-1 (printed page 216): 20, 21, 23, 25, 53, and 110.

The feature explains a customary service role next to an imported Nmap result. It does not initiate a scan, identify a service from the port number alone, or declare a vulnerability.

## Reference list

| Port | Typical transport | Registered/common service | What it is commonly used for |
|---:|---|---|---|
| 20 | TCP | FTP data (ftp-data) | Carries file data during traditional FTP transfers. |
| 21 | TCP | FTP control (ftp) | Carries FTP control commands between a client and server. |
| 23 | TCP | Telnet (telnet) | Supports remote terminal sessions. |
| 25 | TCP | SMTP (smtp) | Transfers email between mail systems. |
| 53 | TCP / UDP | DNS (domain) | Handles Domain Name System queries and responses. |
| 110 | TCP | POP3 (pop3) | Allows email clients to retrieve messages from a mailbox. |

## How PortScope presents the reference

- The expected/common service is shown separately from the service label imported from Nmap XML.
- A consistent label, a different label, or a missing label is described neutrally.
- Ports outside this small textbook list do not receive a reference card from this catalog.
- Reference data does not change the existing project risk score.

## Important limitation

A port assignment is not proof that the associated service is actually running. Network traffic on a registered port does not necessarily correspond to the registered service, and a port number by itself does not prove that a vulnerability exists. Review the Nmap service-detection information and the system's intended configuration before drawing conclusions.

## Sources

1. *DR. Nesma, Network Security*, Chapter 3, Case Project 3-1, printed page 216.
2. [IANA Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers).
