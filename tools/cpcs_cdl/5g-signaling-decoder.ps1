Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

function Find-TShark {
    $choices = @((Get-Command tshark.exe -ErrorAction SilentlyContinue).Source, 'C:\Program Files\Wireshark\tshark.exe', 'D:\Program Files\Wireshark\tshark.exe')
    return $choices | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}
function Get-MessageName([string]$info, [string]$protocol) {
    if ($info -match 'RRC\s*Setup\s*Request') { return 'RRC Setup Request' }
    if ($info -match 'RRC\s*Setup\s*Complete') { return 'RRC Setup Complete' }
    $known = 'RRCSetupRequest','RRCSetupComplete','RRCSetup','NGSetupRequest','NGSetupResponse','InitialUEMessage','InitialContextSetupRequest','InitialContextSetupResponse','UplinkNASTransport','DownlinkNASTransport','F1SetupRequest','F1SetupResponse','InitialULRRCMessageTransfer','DLRRCMessageTransfer','ULRRCMessageTransfer','UEContextReleaseCommand','UEContextSetupRequest','UEContextSetupResponse','ErrorIndication','Reset','Paging'
    foreach ($item in $known) { if ($info -match [regex]::Escape($item)) { return $item } }
    if ($info) { return (($info -split ',')[0]).Trim() }
    return $protocol
}
function Get-Direction([string]$protocol, [string]$message, [string]$src, [string]$dst) {
    $p = $protocol.ToUpper(); $m = $message.ToUpper()
    if ($m -match 'RRC') {
        if ($m -match 'REQUEST|COMPLETE|ULRRC') { return @('UE','gNB','UE → gNB') }
        return @('gNB','UE','gNB → UE')
    }
    if ($p -match 'NGAP') {
        if ($m -match 'NGSETUPREQUEST|INITIALUEMESSAGE|UPLINK|RESPONSE') { return @('gNB','5GC','gNB → 5GC') }
        return @('5GC','gNB','5GC → gNB')
    }
    if ($p -match 'F1AP') {
        if ($m -match 'F1SETUPREQUEST|INITIALUL|ULRRC|RESPONSE') { return @('gNB-DU','gNB-CU','gNB-DU → gNB-CU') }
        return @('gNB-CU','gNB-DU','gNB-CU → gNB-DU')
    }
    return @($src,$dst,"$src → $dst")
}

$form = New-Object System.Windows.Forms.Form
$form.Text = '5G 信令解码工具'; $form.Size = New-Object Drawing.Size(1320,800); $form.MinimumSize = New-Object Drawing.Size(1050,650); $form.StartPosition = 'CenterScreen'; $form.Font = New-Object Drawing.Font('Microsoft YaHei UI',9)
$title = New-Object System.Windows.Forms.Label -Property @{Text='5G 信令解码工具'; Location=New-Object Drawing.Point(16,14); AutoSize=$true; Font=New-Object Drawing.Font('Microsoft YaHei UI',16,[Drawing.FontStyle]::Bold); ForeColor=[Drawing.Color]::FromArgb(11,56,84)}; $form.Controls.Add($title)
$subtitle = New-Object System.Windows.Forms.Label -Property @{Text='提取 NGAP / F1AP 信令，并自动绘制信令方向。'; Location=New-Object Drawing.Point(18,47); AutoSize=$true; ForeColor=[Drawing.Color]::FromArgb(82,97,107)}; $form.Controls.Add($subtitle)
$capture = New-Object System.Windows.Forms.TextBox -Property @{Location=New-Object Drawing.Point(18,78); Size=New-Object Drawing.Size(850,29); Anchor='Top,Left,Right'}; $form.Controls.Add($capture)
$pick = New-Object System.Windows.Forms.Button -Property @{Text='选择 PCAP…'; Location=New-Object Drawing.Point(876,76); Size=New-Object Drawing.Size(110,31); Anchor='Top,Right'}; $form.Controls.Add($pick)
$run = New-Object System.Windows.Forms.Button -Property @{Text='分析并提取信令'; Location=New-Object Drawing.Point(994,76); Size=New-Object Drawing.Size(140,31); Anchor='Top,Right'}; $form.Controls.Add($run)
$export = New-Object System.Windows.Forms.Button -Property @{Text='导出 CSV'; Location=New-Object Drawing.Point(1142,76); Size=New-Object Drawing.Size(105,31); Anchor='Top,Right'}; $form.Controls.Add($export)
$tsLabel = New-Object System.Windows.Forms.Label -Property @{Text='TShark:'; Location=New-Object Drawing.Point(18,119); AutoSize=$true}; $form.Controls.Add($tsLabel)
$tshark = New-Object System.Windows.Forms.TextBox -Property @{Text=(Find-TShark); Location=New-Object Drawing.Point(78,116); Size=New-Object Drawing.Size(1055,27); Anchor='Top,Left,Right'}; $form.Controls.Add($tshark)
$tsPick = New-Object System.Windows.Forms.Button -Property @{Text='选择…'; Location=New-Object Drawing.Point(1142,114); Size=New-Object Drawing.Size(105,31); Anchor='Top,Right'}; $form.Controls.Add($tsPick)
$grid = New-Object System.Windows.Forms.DataGridView -Property @{Location=New-Object Drawing.Point(18,155); Size=New-Object Drawing.Size(1229,365); Anchor='Top,Bottom,Left,Right'; ReadOnly=$true; AllowUserToAddRows=$false; AllowUserToDeleteRows=$false; AutoSizeColumnsMode='Fill'; SelectionMode='FullRowSelect'; MultiSelect=$false; BackgroundColor=[Drawing.Color]::White; RowHeadersVisible=$false}; $form.Controls.Add($grid)
$columns = @('帧号','时间','协议','信令消息','方向','源 IP','目的 IP','SCTP 端口','原始摘要')
foreach ($column in $columns) { [void]$grid.Columns.Add($column,$column) }
$grid.Columns['原始摘要'].Visible = $false
$graph = New-Object System.Windows.Forms.Panel -Property @{Location=New-Object Drawing.Point(18,538); Size=New-Object Drawing.Size(1229,180); Anchor='Bottom,Left,Right'; BackColor=[Drawing.Color]::FromArgb(251,253,255); BorderStyle='FixedSingle'}; $form.Controls.Add($graph)
$status = New-Object System.Windows.Forms.Label -Property @{Text='请选择 .pcap 或 .pcapng 文件'; Location=New-Object Drawing.Point(18,730); AutoSize=$true; Anchor='Bottom,Left'; ForeColor=[Drawing.Color]::FromArgb(11,94,124)}; $form.Controls.Add($status)
$script:records = @()

$pick.Add_Click({ $d=New-Object System.Windows.Forms.OpenFileDialog; $d.Filter='抓包文件|*.pcap;*.pcapng;*.cap|所有文件|*.*'; if($d.ShowDialog() -eq 'OK') {$capture.Text=$d.FileName} })
$tsPick.Add_Click({ $d=New-Object System.Windows.Forms.OpenFileDialog; $d.Filter='TShark|tshark.exe|可执行文件|*.exe'; if($d.ShowDialog() -eq 'OK') {$tshark.Text=$d.FileName} })
$graph.Add_Paint({ param($sender,$e)
    try {
        if (!$grid.CurrentRow) { $e.Graphics.DrawString('双击上方任一信令，查看方向图。',$form.Font,[Drawing.Brushes]::Gray,18,18); return }
        $r=$grid.CurrentRow; $v=@(Get-Direction $r.Cells['协议'].Value $r.Cells['信令消息'].Value $r.Cells['源 IP'].Value $r.Cells['目的 IP'].Value)
        # 直接从控件读取尺寸并转为 Int32，避免 PowerShell 在事件回调中把属性展开为数组。
        [int]$w = [int]$graph.ClientSize.Width; [int]$h = [int]$graph.ClientSize.Height; [int]$y=[int]($h / 2); [int]$x1=150; [int]$x2=[int]($w - 150)
        $brush1=New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(5,102,141)); $brush2=New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb(155,93,229))
        $e.Graphics.FillEllipse($brush1,$x1-55,$y-34,110,68); $e.Graphics.FillEllipse($brush2,$x2-55,$y-34,110,68)
        $fmt=New-Object Drawing.StringFormat; $fmt.Alignment='Center'; $fmt.LineAlignment='Center'; $e.Graphics.DrawString($v[0],(New-Object Drawing.Font('Microsoft YaHei UI',11,[Drawing.FontStyle]::Bold)),[Drawing.Brushes]::White,(New-Object Drawing.RectangleF($x1-50,$y-25,100,50)),$fmt); $e.Graphics.DrawString($v[1],(New-Object Drawing.Font('Microsoft YaHei UI',11,[Drawing.FontStyle]::Bold)),[Drawing.Brushes]::White,(New-Object Drawing.RectangleF($x2-50,$y-25,100,50)),$fmt)
        $pen=New-Object Drawing.Pen([Drawing.Color]::FromArgb(231,111,81),3); $pen.CustomEndCap=New-Object Drawing.Drawing2D.AdjustableArrowCap(5,7); $e.Graphics.DrawLine($pen,$x1+60,$y,$x2-65,$y)
        $e.Graphics.DrawString($r.Cells['信令消息'].Value,(New-Object Drawing.Font('Microsoft YaHei UI',12,[Drawing.FontStyle]::Bold)),[Drawing.Brushes]::FromArgb(22,50,79),[int]($w/2)-120,$y-34); $e.Graphics.DrawString("$($v[2])  |  帧 $($r.Cells['帧号'].Value)  |  $($r.Cells['时间'].Value)",$form.Font,[Drawing.Brushes]::DimGray,[int]($w/2)-180,$y+30)
    } catch {
        # 绘图问题不应中断主窗口；列表与导出仍可正常使用。
        $status.Text = "方向图绘制失败：$($_.Exception.Message)"
    }
})
$grid.Add_CellDoubleClick({ $graph.Invalidate() }); $grid.Add_SelectionChanged({ $graph.Invalidate() })
$run.Add_Click({
    if (!(Test-Path $capture.Text)) {[System.Windows.Forms.MessageBox]::Show('请选择有效的 PCAP/PCAPNG 文件。','未找到文件'); return}; if (!(Test-Path $tshark.Text)) {[System.Windows.Forms.MessageBox]::Show('请安装 Wireshark（含 TShark），或手动选择 tshark.exe。','未找到 TShark'); return}
    $run.Enabled=$false; $status.Text='正在解码抓包，请稍候…'; $form.Refresh()
    try {
        # TShark 使用 /t 表示制表符。若传入 \t，它会输出反斜杠而不是分列，造成界面无结果。
        $args=@('-r',$capture.Text,'-d','sctp.port==38412,ngap','-d','sctp.port==38472,f1ap','-d','sctp.port==38473,f1ap','-Y','ngap or f1ap','-t','ad','-T','fields','-E','header=y','-E','separator=/t','-e','frame.number','-e','frame.time','-e','ip.src','-e','ipv6.src','-e','ip.dst','-e','ipv6.dst','-e','_ws.col.Protocol','-e','_ws.col.Info','-e','sctp.srcport','-e','sctp.dstport')
        $raw=& $tshark.Text @args 2>&1; if ($LASTEXITCODE -ne 0) { throw ($raw | Out-String) }; $script:records=@(); $grid.Rows.Clear()
        $raw | ConvertFrom-Csv -Delimiter "`t" | ForEach-Object { $src=if($_.'ip.src') {$_.'ip.src'} else {$_.'ipv6.src'}; $dst=if($_.'ip.dst') {$_.'ip.dst'} else {$_.'ipv6.dst'}; $msg=Get-MessageName $_.'_ws.col.Info' $_.'_ws.col.Protocol'; $d=Get-Direction $_.'_ws.col.Protocol' $msg $src $dst; $record=[pscustomobject]@{帧号=$_.'frame.number';时间=$_.'frame.time';协议=$_.'_ws.col.Protocol';信令消息=$msg;方向=$d[2];'源 IP'=$src;'目的 IP'=$dst;'SCTP 端口'="$($_.'sctp.srcport') → $($_.'sctp.dstport')";原始摘要=$_.'_ws.col.Info'}; $script:records += $record; [void]$grid.Rows.Add($record.帧号,$record.时间,$record.协议,$record.信令消息,$record.方向,$record.'源 IP',$record.'目的 IP',$record.'SCTP 端口',$record.原始摘要) }
        $status.Text="分析完成：提取到 $($script:records.Count) 条 NGAP / F1AP 信令。双击消息查看方向图。"
    } catch { [System.Windows.Forms.MessageBox]::Show($_.Exception.Message,'分析失败'); $status.Text='分析失败。请检查 TShark 路径和抓包格式。' } finally { $run.Enabled=$true; $graph.Invalidate() }
})
$export.Add_Click({ if(!$script:records.Count) {[System.Windows.Forms.MessageBox]::Show('请先完成抓包分析。','暂无数据'); return}; $d=New-Object System.Windows.Forms.SaveFileDialog; $d.Filter='CSV 文件|*.csv'; $d.FileName="$(Split-Path $capture.Text -LeafBase)_5g_signaling.csv"; if($d.ShowDialog() -eq 'OK') {$script:records | Export-Csv -LiteralPath $d.FileName -NoTypeInformation -Encoding UTF8; $status.Text="已导出：$($d.FileName)"} })
[void]$form.ShowDialog()
