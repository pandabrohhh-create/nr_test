# 5G 信令解码工具

双击 `启动5G信令解码工具.bat`，选择 `.pcap` / `.pcapng`，点击“分析并提取信令”。

工具使用本机的 TShark 解码：NGAP（SCTP 38412）与 F1AP（38472/38473）。它会列出每条信令、源/目的 IP、端口和推断方向；双击列表项即可显示方向图，并可导出 CSV。

依赖：已安装 Wireshark 的 TShark，以及 Windows Python 3。首次启动会自动识别常见的 TShark 安装路径；若未识别，可在界面中手动选择 `tshark.exe`。

方向图的推断规则：

- RRC Setup Request / ULRRC：UE → gNB；下行 RRC：gNB → UE
- NGAP Setup / Initial UE / Uplink NAS：gNB → 5GC；下行 NAS 等：5GC → gNB
- F1AP：以 gNB-DU ↔ gNB-CU 表达。实际 CU/DU 映射取决于部署，IP 与端口仍完整保留在清单中。
