# IKB21403 Chapter 5: Enumeration

**Name:** Ain Hana 
**Class:** L01 B03  
**Attacker:** Kali Linux  
**Victim:** Metasploitable 2 (192.168.56.101)  
**Network:** VirtualBox Host-only

## Challenge 2: Fast Nmap Scan
**Command:** `nmap -F 192.168.56.101`

### Findings
18 open TCP ports were found among the 100 scanned: 21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 53 (DNS), 80 (HTTP), 111 (RPCbind), 139 and 445 (SMB), 513, 514, 2049 (NFS), 2121, 3306 (MySQL), 5432 (PostgreSQL), 5900 (VNC), 6000 (X11) and 8009 (AJP13).

### Evidence
![Challenge 2](c2.png)

### Limitations (Interpretation/Analysis)
The large number of open ports means a wide attack surface. Telnet and FTP send credentials in plain text. This fast scan only checks 100 common TCP ports, so UDP and other ports are not covered. Service names are based on port numbers and versions are not confirmed.

## Challenge 5: TTL OS Fingerprinting
**Command:** `ping -c 4 192.168.56.101`

### Findings
The target replied with TTL=64 (4 packets sent, 4 received, 0% loss), which suggests a Linux/Unix operating system.

### Evidence
![Challenge 5](c5.png)

### Limitations (Interpretation/Analysis)
TTL only gives a rough OS guess. It cannot identify the distribution or version, the default value can be changed by an administrator, and it decreases at every router hop.

## Challenge 7: SMTP VRFY
**Command:** `nc 192.168.56.101 25`, then `VRFY <user>`

### Findings
The server is Postfix (Ubuntu). `root` and `msfadmin` returned `252`, while the fake user `abc123` returned `550 User unknown`. The difference reveals which usernames exist.

### Evidence
![Challenge 7](c7.png)

### Limitations (Interpretation/Analysis)
Attackers can use this to collect usernames for password attacks, so VRFY should be disabled. A 252 reply means the server does not fully verify the user, so the result is inferred from the comparison with 550. Only three names were tested, and EXPN was not tested.

## Challenge 9: FTP Banner
**Command:** `nc 192.168.56.101 21`

### Findings
The FTP service returned the banner `220 (vsFTPd 2.3.4)`, revealing the software name and version.

### Evidence
![Challenge 9](c9.png)

### Limitations (Interpretation/Analysis)
vsFTPd 2.3.4 is associated with a known backdoor (CVE-2011-2523), and the banner helps an attacker identify it. A banner can be changed or faked, and it does not prove the backdoor is present or exploitable. No exploitation was attempted.

## Challenge 10: Anonymous FTP Login
**Command:** `ftp 192.168.56.101` (username: `anonymous`, blank password)

### Findings
Anonymous login was accepted (`230 Login successful`). The directory listing showed only `.` and `..`, so no files or subfolders were visible.

### Evidence
![Challenge 10](c10.png)

### Limitations (Interpretation/Analysis)
Anonymous access lets anyone connect without valid credentials and should be disabled if not needed. No sensitive data was exposed in this listing. Upload permission and file download were not tested.

## Challenge 12: Enum4linux
**Commands:** `enum4linux -a 192.168.56.101`, `enum4linux -U 192.168.56.101`, `enum4linux -S 192.168.56.101`

### Findings
A null session (blank username and password) was accepted. 35 user accounts were listed, including `root`, `msfadmin`, `user`, `service` and `postgres`. The shares found were `print$`, `tmp`, `opt`, `IPC$` and `ADMIN$`, and `tmp` could be mapped and listed anonymously. The server runs Samba 3.0.20-Debian.

### Evidence
![Users](c12a.png)
![Shares](c12b.png)

### Limitations (Interpretation/Analysis)
Anonymous users can collect account names and access a share, which helps password attacks. Samba 3.0.20 is outdated and has known vulnerabilities. Write access to `tmp` was not confirmed, and no passwords were tested or exploits attempted.

## Challenge 13: NFS Exports
**Command:** `showmount -e 192.168.56.101`

### Findings
The server exports the root directory `/` to everyone (`*`).

### Evidence
![Challenge 13](c13.png)

### Limitations (Interpretation/Analysis)
This is a critical misconfiguration because any host that can reach the server may try to mount the whole file system. The export should be restricted to specific trusted hosts and folders. `showmount` does not show read or write permissions, and the share was not mounted or tested.

## Challenge 16: Version Detection
**Command:** `nmap -sV 192.168.56.101`

### Findings
23 open TCP ports were found. Key versions: vsftpd 2.3.4 (21), OpenSSH 4.7p1 (22), Postfix smtpd (25), ISC BIND 9.4.2 (53), Apache 2.2.8 (80), Samba 3.X - 4.X (139/445), ProFTPD 1.3.1 (2121), MySQL 5.0.51a (3306), PostgreSQL 8.3 (5432), UnrealIRCd (6667) and a service identified as a root bindshell (1524).

### Evidence
![Challenge 16](c16.png)

### Limitations (Interpretation/Analysis)
Several services are outdated, and vsftpd 2.3.4 is associated with a known backdoor. The bindshell on port 1524 is a critical risk. Version detection relies on banners and probe responses, which can be inaccurate or faked, and Samba is only shown as a range. Only the 1000 most common TCP ports were scanned.

## Challenge 17: OS Detection
**Command:** `sudo nmap -O 192.168.56.101`

### Findings
The target is a general purpose device running Linux 2.6.X (details: Linux 2.6.9 - 2.6.33), at a network distance of 1 hop.

### Evidence
![Challenge 17](c17.png)

### Limitations (Interpretation/Analysis)
Linux 2.6 is an end-of-life kernel, so it may carry unpatched vulnerabilities. The result is a version range based on TCP/IP fingerprinting, not an exact version. No accuracy percentage was displayed in this output, and firewalls or virtualisation can affect the result.

## Challenge 19: RPC Info
**Command:** `rpcinfo -p 192.168.56.101`

### Findings
The RPC services registered are portmapper (port 111), status, nfs (port 2049), nlockmgr and mountd, over TCP and UDP.

### Evidence
![Challenge 19](c19.png)

### Limitations (Interpretation/Analysis)
This reveals the NFS-related services and their ports, which helps an attacker plan further enumeration, especially with `/` exported in Challenge 13. Access to port 111 should be restricted. The list shows registered services only and does not prove any of them is vulnerable.


## Challenge 4: SNMPwalk
**Command:** `snmpwalk -v1 -c public 192.168.56.101`

### Findings
The request timed out (`Timeout: No Response from 192.168.56.101`). The target did not answer SNMP version 1 queries using the community string `public`, so no system information (sysName, sysDescr, interfaces, uptime) was leaked.

### Evidence
![Challenge 4](c4.png)

### Limitations (Interpretation/Analysis)
No response means SNMP is probably not running, or the default `public` community string is not accepted, which is good for security. SNMP uses UDP port 161, and the earlier TCP scans in Challenge 2 and 16 do not cover UDP, so the service state is not confirmed by this result alone (see Challenge 14 for the UDP port state). Other community strings and SNMP versions (v2c, v3) were not tested.

## Challenge 8: NTP Enumeration
**Command:** `sudo nmap -sU -p123 --script ntp-info 192.168.56.101`

### Findings
Port 123/udp (NTP) was reported as `closed`. The `ntp-info` script returned no output, so no time peers, stratum level or system information were obtained. The suggested command `ntpq -p` was not used because the `ntpq` tool is not installed on Kali, and the lab network is Host-only with no internet access to install it. Nmap was used to test the same service.

### Evidence
![Challenge 8](c8.png)

### Limitations (Interpretation/Analysis)
A closed NTP port means the target does not run an NTP server on the default port, so no peer list could be shown, unlike the expected output of `ntpq -p`. This means no time server information is exposed. NTP on a non-standard port was not tested. UDP scan results are less reliable than TCP, and `ntpq` itself was not run, so peer details such as stratum could not be compared.

## Challenge 11: SMB NSE Enumeration
**Commands:** `nmap --script smb-os-discovery -p445 192.168.56.101`, `nmap --script smb-enum-users -p445 192.168.56.101`

### Findings
The target runs Unix with Samba 3.0.20-Debian. Computer name is `metasploitable`, domain name is `localdomain` and FQDN is `metasploitable.localdomain`. 35 accounts were enumerated. Only `msfadmin` and `user` were not flagged as disabled.

### Evidence
![OS Discovery](c11a.png)
![SMB Users](c11b.png)

### Limitations (Interpretation/Analysis)
SMB reveals system details and usernames without supplied credentials, which helps an attacker choose targets. The account flags come from Samba and may not reflect whether the Linux account can log in through other services. No passwords were tested.

## Challenge 14: SNMP NSE
**Commands:** `sudo nmap -sU -p161 --script=snmp-sysdescr 192.168.56.101`, `sudo nmap -sU -p161 --script=snmp-processes 192.168.56.101`

### Findings
Port 161/udp was reported as `closed` in both scans. Because the port is closed, neither script returned any output, so no OS description and no running processes were obtained through SNMP.

### Evidence
![Challenge 14](c14.png)

### Limitations (Interpretation/Analysis)
This confirms the SNMP service is not running on the default UDP port, which supports the timeout seen in Challenge 4 and means no information is leaked this way. SNMP on a non-standard port was not tested. UDP scans can be less reliable than TCP scans because there is no handshake, although a `closed` state is normally returned when the host sends back an ICMP port unreachable message.

## Challenge 15: DNS Zone Transfer
**Command:** `dig axfr localdomain @192.168.56.101`

### Findings
The zone transfer request failed (`; Transfer failed.`). The DNS server (ISC BIND 9.4.2, found in Challenge 16) did not return the full list of DNS records.

### Evidence
![Challenge 15](c15.png)

### Limitations (Interpretation/Analysis)
A failed transfer means this DNS server is not exposing its zone to arbitrary hosts, which is the secure result. Only the domain `localdomain` was tested. Other zone names on this server were not tested, so this does not prove that no zone can be transferred. The BIND version is old, which is a separate risk.

## Challenge 18: Finger Enumeration
**Command:** `finger @192.168.56.101`

### Findings
The connection was refused (`finger: connect: Connection refused`). The Finger service (port 79) is not running on the target. This matches the earlier scans, where port 79 was not listed as open.

### Evidence
![Challenge 18](c18.png)

### Limitations (Interpretation/Analysis)
A refused connection means no user information is exposed through Finger, which is the secure result, because the service can leak logged-in usernames. This only shows that port 79 is closed on the tested IP. It does not test whether Finger runs on a different port. No users could be enumerated with this method.

## Challenge 20: DNSSEC Enumeration
**Command:** `nmap --script dns-nsec-enum --script-args dns-nsec-enum.domains=localdomain -p53 192.168.56.101`

### Findings
Port 53/tcp (DNS) is open, but the script reported `No NSEC records found`. No extra DNS entries were disclosed through an NSEC chain for the domain `localdomain`.

### Evidence
![Challenge 20](c20.png)

### Limitations (Interpretation/Analysis)
The result suggests the DNS server does not use DNSSEC with NSEC records for this zone, so there is no NSEC chain to walk and hidden records could not be listed. Only the domain `localdomain` was tested, and the server runs an old BIND version (9.4.2, from Challenge 16). A server without DNSSEC is not protected against forged DNS responses.

## Challenge 23: DNS Cache Snooping
**Command:** `dig example.com @192.168.56.101 +norecurse`

### Findings
The DNS server replied with status NOERROR but returned no answer (`ANSWER: 0`). It returned 13 authority records pointing to the root servers (`.ROOT-SERVERS.NET.`) instead of an IP address for `example.com`. The flags show `ra`, which means the server supports recursion.

### Evidence
![Challenge 23](c23.png)

### Limitations (Interpretation/Analysis)
Cache snooping works by asking the server for a domain with recursion turned off (`+norecurse`). The server can then only answer from its own cache. If an IP address is returned, the domain was recently queried by someone using this server. If there is no answer and only a referral to the root servers, as seen here, the domain is not in the cache. So `example.com` was not cached. An attacker could repeat this for many domains to learn what users of this DNS server have visited. This test checked one domain only, and an empty cache here may simply mean no one has looked it up recently, so a positive example was not shown. Since the server has recursion enabled for anyone, it should be restricted to trusted clients.

## Challenge 27: IPv6 Discovery
**Command:** `sudo nmap -6 -O fe80::a00:27ff:fea7:ac30%eth0`

### Findings
The target responds on IPv6 with the link-local address `fe80::a00:27ff:fea7:ac30`, which was taken from the target's `ifconfig` output. Four IPv6-enabled services are open: 22 (SSH), 53 (DNS), 2121 (ccproxy-ftp) and 5432 (PostgreSQL). The OS guess is Linux 2.6.X (details: Linux 2.6.18 - 2.6.34), at a network distance of 1 hop.

### Evidence
![Challenge 27](c27.png)

### Limitations (Interpretation/Analysis)
Far fewer services are reachable over IPv6 (4 ports) than over IPv4 (23 ports in Challenge 16), so IPv6 filtering is stricter in practice, but security tools and firewalls that only check IPv4 could miss these services. The address is link-local, so it only works inside the same local network and needs the interface name (`%eth0`). The OS result is a range, not an exact version, and only the 1000 most common ports were scanned.

## Challenge 29: SMTP Enumeration via Nmap
**Commands:** `nmap -p25 --script=smtp-enum-users 192.168.56.101`, `nmap -p25 --script=smtp-open-relay 192.168.56.101`

### Findings
Port 25 is open (SMTP). The `smtp-enum-users` script returned no usernames and reported that the RCPT method returned an unhandled status code. The `smtp-open-relay` script reported that the server does not seem to be an open relay, as all tests failed.

### Evidence
![SMTP Nmap Scripts](c29.png)

### Limitations (Interpretation/Analysis)
The user enumeration script could not complete, so this result does not prove that users cannot be enumerated. In Challenge 7, manual VRFY commands did reveal valid usernames, so the manual method worked where the script did not. The open relay result means the server rejected the relay tests used by this script, but other relay techniques were not tested.






