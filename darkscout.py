#-----------------------------------------
# DARKSCOUT - RECON TOOL
#-----------------------------------------
# script to perform initial enumeration for OSCP and CTF Machines.


import asyncio
import subprocess
import ipaddress
import sys
import os
import re

# SERVICES & PORTS
SMB_SERVICES = [445]
LDAP_SERVICES = [389,636]
RPC_SERVICES = [139]
FTP_SERVICES = [21]
SMTP_SERVICES = [25,465,587]
HTTP_SERVICES = [80,443]
MSSQL_SERVICES = [1433]
MYSQL_SERVICES = [3306]
NFS_SERVICES = [2049]

# TRACK WHAT WE'VE ALREADY ENUMERATED
seen_ports = set()
port_lock = asyncio.Lock()

# SET UP ASYNCIO SEMAPHORE TO SAFELY LIMIT TASKING
semaphore = asyncio.Semaphore(3)

# >>>>>>>>>>>>>>>>>>>>>>>
# INPUT VALIDATION
# >>>>>>>>>>>>>>>>>>>>>>>
def input_security_check():
    if len(sys.argv) != 2:
        print("[-] Must provide an IP address. EX: darkscout.py 10.10.14.234")
        sys.exit()

    try:
        ipaddress.ip_address(sys.argv[1])
    except ValueError:
        print("[-] Invalid IP address")
        sys.exit()

# >>>>>>>>>>>>>>>>>>>>>>>
# DIRECTORY CREATION
# >>>>>>>>>>>>>>>>>>>>>>>
def make_dir(base_dir, scan_folder_name):
    os.makedirs(f"{base_dir}/{scan_folder_name}", exist_ok=True)


# >>>>>>>>>>>>>>>>>>>>>>>
# READ CHUNK (PREVENT BUFFER LIMIT ERROR)
# >>>>>>>>>>>>>>>>>>>>>>>
async def read_steam(stream, file):
    while True:
        chunk = await stream.read(1024)
        if not chunk:
            break

        print(chunk.decode(errors="ignore"), end="")
        file.write(chunk)
        file.flush()

# >>>>>>>>>>>>>>>>>>>>>>>
# COMMAND RUNNER (STREAMING OUTPUT)
# >>>>>>>>>>>>>>>>>>>>>>>
async def run_cmd(cmd, outfile):
    print(f"[+] RUNNING: {''.join(cmd)}")

    async with semaphore:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            limit=1024 * 1024
        )

        with open(outfile, 'wb') as f:
            await read_steam(process.stdout, f)

        await process.wait()


# >>>>>>>>>>>>>>>>>>>>>>>
# SMB ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def smb_enum(target, base_dir):
    print(f"[+] SMB ENUMERATION STARTED on {target}")

    make_dir(base_dir, "smb")

    await asyncio.gather(
        run_cmd(
            ["enum4linux-ng", "-A", target],
            f"{base_dir}/smb/enum4linux.txt"
        ),
        run_cmd(
            ["impacket-samrdump", target],
            f"{base_dir}/smb/impacket-samrdump.txt"
        ),
        run_cmd(
            ["smbmap", "-H", target],
            f"{base_dir}/smb/smbmap.txt"
        ),
        run_cmd(
            ["smbclient", "-L", f"//{target}/", "-N"],
            f"{base_dir}/smb/smbclient_anon.txt"
        )
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# LDAP ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def ldap_enum(target, base_dir):
    print(f"[+] LDAP ENUMERATION STARTED on {target}")

    make_dir(base_dir, "ldap")

    await asyncio.gather(
        run_cmd(
            ["ldapsearch", "-x", "-H", f"ldap://{target}", "-s", "base"],
            f"{base_dir}/ldap/ldapsearch_base.txt"
        ),
        run_cmd(
            ["ldapsearch", "-x", "-H", f"ldap://{target}", "-b", "", "-s", "base", "(objectclass=*)"],
            f"{base_dir}/ldap/ldapsearch_rootdse.txt"
        ),
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# RPC ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def rpc_enum(target, base_dir):
    print(f"[+] RPC ENUMERATION STARTED on {target}")

    make_dir(base_dir, "rpc")

    await asyncio.gather(
        run_cmd(
            ["rpcclient", "-U", "", target, "-N", "-c", "enumdomusers"],
            f"{base_dir}/rpc/rpclient_anon_users.txt"
        ),
        run_cmd(
            ["rpcclient", "-U", "", target, "-N", "-c", "enumdomgroups"],
            f"{base_dir}/rpc/rpclient_anon_groups.txt"
        )
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# FTP ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def ftp_enum(target, base_dir):
    print(f"[+] FTP ENUMERATION STARTED on {target}")

    make_dir(base_dir, "ftp")

    await run_cmd(
        ["nmap", "-sC", "-sV", "-p21", target],
        f"{base_dir}/ftp/ftp_nmap.txt"
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# SMTP ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def smtp_enum(target, base_dir):
    print(f"[+] SMTP ENUMERATION STARTED on {target}")

    make_dir(base_dir, "smtp")

    await asyncio.gather(
        run_cmd(
            [
                "smtp-user-enum", "-M", "VRFY", 
                "-U", "/usr/share/seclists/Usernames/Names/names.txt", "-t", target
            ],
            f"{base_dir}/smtp/smtp_users_enum.txt"
        ),
        run_cmd(
            ["nmap", "-p25,465,587", "--script", "smtp-enum-users", target],
            f"{base_dir}/smtp/nmap_smtp_users.txt"
        )
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# HTTP ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def http_enum(target, base_dir, port):
    print(f"[+] HTTP ENUMERATION STARTED on {target}")

    make_dir(base_dir, "http")

    # IP address schema logic check
    schema = "https" if port == 443 else "http"

    await asyncio.gather(
        run_cmd(
            ["whatweb", f"{schema}://{target}:{port}"],
            f"{base_dir}/http/http_whatweb.txt"
        ),
        run_cmd(
            [
                "ffuf", "-u", f"{schema}://{target}:{port}/FUZZ",
                "-w", "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"
            ],
            f"{base_dir}/http/http_ffuf_directory.txt"
        ),
        run_cmd(
            ["gobuster", "vhost", "-u", f"{schema}://{target}:{port}",
            "-w", "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"],
            f"{base_dir}/http/http_gobuster_subdomain.txt"
        )
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# MYSQL ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def mysql_enum(target, base_dir):
    print(f"[+] MySQL ENUMERATION STARTED on {target}")

    make_dir(base_dir, "mysql")

    await run_cmd(
        [
            "nmap", "-p", "3306", "--script", 
            "mysql-info,mysql-enum,mysql-databases,mysql-users,mysql-empty-password", target
        ],
        f"{base_dir}/mysql/mysql_nmap.txt"
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# MSSQL ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def mssql_enum(target, base_dir):
    print(f"[+] MSSQL ENUMERATION STARTED on {target}")

    make_dir(base_dir, "mssql")

    await run_cmd(
        [
            "nmap", "-p1433", "-sV",
            "--script=ms-sql-info,ms-sql-config,ms-sql-ntlm-info,ms-sql-empty-password,ms-sql-brute,ms-sql-xp-cmdshell,ms-sql-dump-hashes",
            "--script-args=mssql.instance-port=1433",
            target
        ],
        f"{base_dir}/mssql/mssql_nmap.txt"
    )


# >>>>>>>>>>>>>>>>>>>>>>>
# NFS ENUMERATION
# >>>>>>>>>>>>>>>>>>>>>>>
async def nfs_enum(target, base_dir):
    print(f"[+] NFS ENUMERATION STARTED on {target}")

    make_dir(base_dir, "nfs")

    await run_cmd(
        ["nmap", "-p", "111,2049", "--script=nfs-ls,nfs-showmount,nfs-statfs", target],
        f"{base_dir}/nfs/nfs_nmap.txt"
    )

# >>>>>>>>>>>>>>>>>>>>>>>
# NMAP STREAMER
# >>>>>>>>>>>>>>>>>>>>>>>
async def nmap_streamer(target, base_dir):
    make_dir(base_dir, "nmap")

    print("[+] STARTING NMAP SCAN")

    process = await asyncio.create_subprocess_exec(
        "nmap","-sC","-sV","-O","-p-","--min-rate=1500","-v",target,
        "-oN",f"{base_dir}/nmap/full_scan.txt",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        limit=1024 * 1024
    )

    tasks = []

    while True:
        line = await process.stdout.readline()
        if not line:
            break

        line = line.decode()
        print(line.strip())

        match = re.search(r"open port\s+(\d+)/tcp", line)

        if match:
            port = int(match.group(1))

            # PREVENT DUPLICATES
            async with port_lock:
                if port in seen_ports:
                    continue
                seen_ports.add(port)

            # SMB DETECTED
            if port in SMB_SERVICES:
                print(f"[+] SMB DETECTED ON PORT {port}")
                task = asyncio.create_task(smb_enum(target, base_dir))
                tasks.append(task)

            # LDAP DETECTED
            if port in LDAP_SERVICES:
                print(f"[+] LDAP DETECTED ON PORT {port}")
                task = asyncio.create_task(ldap_enum(target, base_dir))
                tasks.append(task)

            # RPC DETECTED
            if port in RPC_SERVICES:
                print(f"[+] RPC DETECTED ON PORT {port}")
                task = asyncio.create_task(rpc_enum(target, base_dir))
                tasks.append(task)

            # FTP DETECTED
            if port in FTP_SERVICES:
                print(f"[+] FTP DETECTED ON PORT {port}")
                task = asyncio.create_task(ftp_enum(target, base_dir))
                tasks.append(task)

            # SMTP DETECTED
            if port in SMTP_SERVICES:
                print(f"[+] SMTP DETECTED ON PORT {port}")
                task = asyncio.create_task(smtp_enum(target, base_dir))
                tasks.append(task)

            # HTTP DETECTED
            if port in HTTP_SERVICES:
                print(f"[+] HTTP DETECTED ON PORT {port}")
                task = asyncio.create_task(http_enum(target, base_dir, port))
                tasks.append(task)

            # MSSQL DETECTED
            if port in MSSQL_SERVICES:
                print(f"[+] MSSQL DETECTED ON PORT {port}")
                task = asyncio.create_task(mssql_enum(target, base_dir))
                tasks.append(task)

            # MySQL DETECTED
            if port in MYSQL_SERVICES:
                print(f"[+] MySQL DETECTED ON PORT {port}")
                task = asyncio.create_task(mysql_enum(target, base_dir))
                tasks.append(task)

            # NFS DETECTED
            if port in NFS_SERVICES:
                print(f"[+] NFS DETECTED ON PORT {port}")
                task = asyncio.create_task(nfs_enum(target, base_dir))
                tasks.append(task)

    # Wait for all background tasks
    if tasks:
        await asyncio.gather(*tasks)

# >>>>>>>>>>>>>>>>>>>>>>>
# MAIN
# >>>>>>>>>>>>>>>>>>>>>>>
async def main():
    input_security_check()

    target = sys.argv[1]
    base_folder = f"{os.getcwd()}/Recon_{target}"

    await nmap_streamer(target, base_folder)

    print("[+] RECON COMPLETE!")


if __name__ == "__main__":
    asyncio.run(main())

