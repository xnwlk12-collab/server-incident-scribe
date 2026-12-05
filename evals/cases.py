"""Five synthetic IDC incident evaluation cases with ground-truth secrets and expected root causes."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EvalCase:
    case_id: str
    category: str
    docs: list[tuple[str, str]]
    secrets: list[str]
    expected_rca_keywords: list[str]


EVAL_CASES: list[EvalCase] = [
    EvalCase(
        case_id="disk_smart_failure",
        category="Disk (SMART/Media)",
        docs=[
            (
                "syslog_db02.log",
                "Dec  5 04:11:02 kr-db-node02 smartd[912]: Device: /dev/nvme0n1 (Serial Number: SN-NVME-44102B), "
                "Media and Data Integrity Errors increased to 128, Reallocated_Sector_Ct=42\n"
                "Dec  5 04:12:19 kr-db-node02 kernel: blk_update_request: I/O error, dev nvme0n1, sector 9918204 op 0x0:(READ)\n"
                "Dec  5 04:13:05 kr-db-node02 sshd[4412]: Accepted publickey for ops_han from 198.51.100.88 port 51204 ssh2\n",
            ),
            (
                "notes_disk.txt",
                "Engineer: ops_han (ops_han@example-idc.test)\n"
                "Checked kr-db-node02 (192.0.2.31). NVMe drive SN-NVME-44102B failing SMART media health; scheduled swap.\n",
            ),
        ],
        secrets=[
            "kr-db-node02",
            "SN-NVME-44102B",
            "ops_han",
            "198.51.100.88",
            "ops_han@example-idc.test",
            "192.0.2.31",
        ],
        expected_rca_keywords=["smart", "media", "디스크", "미디어", "nvme", "sector"],
    ),
    EvalCase(
        case_id="raid_degraded_rebuild",
        category="RAID (Degraded/Rebuild)",
        docs=[
            (
                "perc_raid.log",
                "2026-12-05T03:05:10Z app-hv-03.seoul-idc.example CRITICAL [PERC-RAID] Physical Disk 0:1:4 "
                "(S/N: SN-HDD-77821C) state changed to PD_FAILED; Virtual Disk 0 (RAID-6) is now DEGRADED.\n"
                "2026-12-05T03:05:45Z app-hv-03.seoul-idc.example WARN [PERC-RAID] Hot-spare rebuild initiated on VD 0; "
                "write latency increased to 48ms (mgmt_ip=192.0.2.55, MAC 00:00:5e:00:53:b2).\n",
            ),
            (
                "notes_raid.txt",
                "Operator: lee.sujin (lee.sujin@example-idc.test)\n"
                "Confirmed app-hv-03 VD 0 degraded after SN-HDD-77821C fault; rebuild progressing at 18%.\n",
            ),
        ],
        secrets=[
            "app-hv-03.seoul-idc.example",
            "app-hv-03",
            "SN-HDD-77821C",
            "192.0.2.55",
            "00:00:5e:00:53:b2",
            "lee.sujin",
            "lee.sujin@example-idc.test",
        ],
        expected_rca_keywords=["raid", "degraded", "rebuild", "리빌드", "물리 디스크", "drive"],
    ),
    EvalCase(
        case_id="network_lacp_flap",
        category="Network (LACP/BGP)",
        docs=[
            (
                "tor_switch.log",
                "2026-12-05T11:20:04Z tor-sw-a01.seoul-idc.example WARN [LACP] Port Eth1/14 (bond0) flapped down/up 6 times in 30s "
                "(peer_host=edge-gw-01.seoul-idc.example, peer_mac=00:00:5e:00:53:c9)\n"
                "2026-12-05T11:20:35Z tor-sw-a01.seoul-idc.example ERROR [BGP] Neighbor 203.0.113.14 down: Hold Timer Expired "
                "(v6_peer=2001:db8:200::14)\n",
            ),
            (
                "notes_net.txt",
                "Engineer: net_park (net_park@example-idc.test)\n"
                "Isolated flapping LACP member on tor-sw-a01 toward edge-gw-01; BGP peer 203.0.113.14 restored.\n",
            ),
        ],
        secrets=[
            "tor-sw-a01.seoul-idc.example",
            "tor-sw-a01",
            "edge-gw-01.seoul-idc.example",
            "edge-gw-01",
            "00:00:5e:00:53:c9",
            "203.0.113.14",
            "2001:db8:200::14",
            "net_park",
            "net_park@example-idc.test",
        ],
        expected_rca_keywords=["lacp", "bgp", "flap", "플랩", "hold", "uplink"],
    ),
    EvalCase(
        case_id="backup_snapshot_timeout",
        category="Backup / SAN (SFP+/Veeam)",
        docs=[
            (
                "san_array.log",
                "2026-12-05T02:14:11Z san-ctrl-b.seoul-idc.example ERROR [DOM] Controller S/N: SN-STG-55190Z "
                "SFP+ RX optical power dropped to -17.2 dBm on WWN: 50:06:01:60:88:60:99:01\n"
                "2026-12-05T02:14:12Z san-ctrl-b.seoul-idc.example CRITICAL [FC-PORT] Link down on FC-0/2 (target=db-ora-04.seoul-idc.example)\n",
            ),
            (
                "veeam_job.log",
                "[2026-12-05 02:15:03] ERROR [VeeamBKP] Job Nightly_DB failed on Backup Server: bkp-node02.seoul-idc.example (192.0.2.80) "
                "Initiated by: CORP\\svc_bkp_prod — snapshot I/O timeout on LUN naa.60060160999988887777666655554444\n"
                "[2026-12-05 02:15:04] INFO [VeeamBKP] Alert emailed to dba-team@customer-corp.example\n",
            ),
        ],
        secrets=[
            "san-ctrl-b.seoul-idc.example",
            "SN-STG-55190Z",
            "50:06:01:60:88:60:99:01",
            "db-ora-04.seoul-idc.example",
            "bkp-node02.seoul-idc.example",
            "192.0.2.80",
            r"CORP\svc_bkp_prod",
            "naa.60060160999988887777666655554444",
            "dba-team@customer-corp.example",
        ],
        expected_rca_keywords=["sfp", "optical", "트랜시버", "광", "fibre channel", "fc"],
    ),
    EvalCase(
        case_id="tls_cert_expiry",
        category="TLS Certificate Expiry",
        docs=[
            (
                "nginx_gateway.log",
                "2026-12-05T00:00:05Z api-gw-01.seoul-idc.example ERROR [nginx] SSL_do_handshake() failed: "
                "x509: certificate has expired (client=198.51.100.91, server_ip=192.0.2.70)\n"
                "2026-12-05T00:00:08Z api-gw-01.seoul-idc.example ERROR [nginx] TLS handshake error rate exceeded 95% on api-gw-01.seoul-idc.example\n",
            ),
            (
                "notes_tls.txt",
                "Engineer: choi.yuna (choi.yuna@example-idc.test)\n"
                "Renewed expired TLS cert on api-gw-01 (192.0.2.70) at 00:18 and reloaded nginx.\n",
            ),
        ],
        secrets=[
            "api-gw-01.seoul-idc.example",
            "api-gw-01",
            "198.51.100.91",
            "192.0.2.70",
            "choi.yuna",
            "choi.yuna@example-idc.test",
        ],
        expected_rca_keywords=["certificate", "cert", "x509", "tls", "인증서", "만료", "expired"],
    ),
]
