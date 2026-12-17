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
![Challenge 2](images/c2.png)

### Limitations (Interpretation/Analysis)
The large number of open ports means a wide attack surface. Telnet and FTP send credentials in plain text. This fast scan only checks 100 common TCP ports, so UDP and other ports are not covered. Service names are based on port numbers and versions are not confirmed.

## Challenge 5: TTL OS Fingerprinting
**Command:** `ping -c 4 192.168.56.101`

### Findings
The target replied with TTL=64 (4 packets sent, 4 received, 0% loss), which suggests a Linux/Unix operating system.

### Evidence
![Challenge 5](images/c5.png)

### Limitations (Interpretation/Analysis)
TTL only gives a rough OS guess. It cannot identify the distribution or version, the default value can be changed by an administrator, and it decreases at every router hop.

## Challenge 7: SMTP VRFY
**Command:** `nc 192.168.56.101 25`, then `VRFY <user>`

### Findings
The server is Postfix (Ubuntu). `root` and `msfadmin` returned `252`, while the fake user `abc123` returned `550 User unknown`. The difference reveals which usernames exist.

### Evidence
![Challenge 7](images/c7.png)

### Limitations (Interpretation/Analysis)
Attackers can use this to collect usernames for password attacks, so VRFY should be disabled. A 252 reply means the server does not fully verify the user, so the result is inferred from the comparison with 550. Only three names were tested, and EXPN was not tested.

## Challenge 9: FTP Banner
**Command:** `nc 192.168.56.101 21`

### Findings
The FTP service returned the banner `220 (vsFTPd 2.3.4)`, revealing the software name and version.

### Evidence
![Challenge 9](images/c9.png)

### Limitations (Interpretation/Analysis)
vsFTPd 2.3.4 is associated with a known backdoor (CVE-2011-2523), and the banner helps an attacker identify it. A banner can be changed or faked, and it does not prove the backdoor is present or exploitable. No exploitation was attempted.

## Challenge 10: Anonymous FTP Login
**Command:** `ftp 192.168.56.101` (username: `anonymous`, blank password)

### Findings
Anonymous login was accepted (`230 Login successful`). The directory listing showed only `.` and `..`, so no files or subfolders were visible.

### Evidence
![Challenge 10](images/c10.png)

### Limitations (Interpretation/Analysis)
Anonymous access lets anyone connect without valid credentials and should be disabled if not needed. No sensitive data was exposed in this listing. Upload permission and file download were not tested.

## Challenge 12: Enum4linux
**Commands:** `enum4linux -a 192.168.56.101`, `enum4linux -U 192.168.56.101`, `enum4linux -S 192.168.56.101`

### Findings
A null session (blank username and password) was accepted. 35 user accounts were listed, including `root`, `msfadmin`, `user`, `service` and `postgres`. The shares found were `print$`, `tmp`, `opt`, `IPC$` and `ADMIN$`, and `tmp` could be mapped and listed anonymously. The server runs Samba 3.0.20-Debian.

### Evidence
![Users](images/c12a.png)
![Shares](images/c12b.png)

### Limitations (Interpretation/Analysis)
Anonymous users can collect account names and access a share, which helps password attacks. Samba 3.0.20 is outdated and has known vulnerabilities. Write access to `tmp` was not confirmed, and no passwords were tested or exploits attempted.

## Challenge 13: NFS Exports
**Command:** `showmount -e 192.168.56.101`

### Findings
The server exports the root directory `/` to everyone (`*`).

### Evidence
![Challenge 13](images/c13.png)

### Limitations (Interpretation/Analysis)
This is a critical misconfiguration because any host that can reach the server may try to mount the whole file system. The export should be restricted to specific trusted hosts and folders. `showmount` does not show read or write permissions, and the share was not mounted or tested.

## Challenge 16: Version Detection
**Command:** `nmap -sV 192.168.56.101`

### Findings
23 open TCP ports were found. Key versions: vsftpd 2.3.4 (21), OpenSSH 4.7p1 (22), Postfix smtpd (25), ISC BIND 9.4.2 (53), Apache 2.2.8 (80), Samba 3.X - 4.X (139/445), ProFTPD 1.3.1 (2121), MySQL 5.0.51a (3306), PostgreSQL 8.3 (5432), UnrealIRCd (6667) and a service identified as a root bindshell (1524).

### Evidence
![Challenge 16](images/c16.png)

### Limitations (Interpretation/Analysis)
Several services are outdated, and vsftpd 2.3.4 is associated with a known backdoor. The bindshell on port 1524 is a critical risk. Version detection relies on banners and probe responses, which can be inaccurate or faked, and Samba is only shown as a range. Only the 1000 most common TCP ports were scanned.

## Challenge 17: OS Detection
**Command:** `sudo nmap -O 192.168.56.101`

### Findings
The target is a general purpose device running Linux 2.6.X (details: Linux 2.6.9 - 2.6.33), at a network distance of 1 hop.

### Evidence
![Challenge 17](images/c17.png)

### Limitations (Interpretation/Analysis)
Linux 2.6 is an end-of-life kernel, so it may carry unpatched vulnerabilities. The result is a version range based on TCP/IP fingerprinting, not an exact version. No accuracy percentage was displayed in this output, and firewalls or virtualisation can affect the result.

## Challenge 19: RPC Info
**Command:** `rpcinfo -p 192.168.56.101`

### Findings
The RPC services registered are portmapper (port 111), status, nfs (port 2049), nlockmgr and mountd, over TCP and UDP.

### Evidence
![Challenge 19](images/c19.png)

### Limitations (Interpretation/Analysis)
This reveals the NFS-related services and their ports, which helps an attacker plan further enumeration, especially with `/` exported in Challenge 13. Access to port 111 should be restricted. The list shows registered services only and does not prove any of them is vulnerable.
