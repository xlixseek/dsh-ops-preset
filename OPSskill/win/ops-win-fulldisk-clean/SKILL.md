---
name: ops-win-fulldisk-clean
description: "Windows 全盘/多分区空间画像与清理的附属技能（主技能是 ops-win-sysdisk-clean）：扫描阶段 L0 只读，按固定磁盘（DriveType=3）逐卷统计容量余量、目录与大文件排行、时间分布与数据价值类别，带分盘深度/数量/耗时上限，跳过重解析点、权限缺失只记盲区；清理阶段沿用 S0–S3 四级分级与 S3 系统区锁死，非系统盘的仓库、镜像、媒体、数据库与归档报告默认不进一键清理。仅在用户显式点名或明确要求「全盘扫描 / 多盘清理 / 磁盘空间画像」时加载正文，常规对话不主动读取。"
---

# 全盘扫描与清理（Windows，多分区 / 全盘）

## 这是什么

回答三个问题：**这台机器每块盘的空间被谁占了**、**哪些盘上的东西碰不得**、**跨盘清理该怎么排先后**。

这是阶段二的附属技能，主技能是 `系统盘清理.skill`（`ops-win-sysdisk-clean`）。两者是主从关系，不是替代关系：

| 诉求 | 用哪个 |
|---|---|
| C 盘红了，只想快速找出可删项 | `系统盘清理.skill`（单盘、章节更细） |
| 想看清 D:/E:/F: 各盘分布、跨盘大目录/大文件、多卷统筹 | 本技能（全盘画像 + 跨盘清理规划） |
| 想迁移软件/虚拟机到别的盘、按盘做长期治理 | 本技能先出画像，再按 `变更护栏.skill` 走迁移变更单 |

**唯一交付物**是一份报告（`fulldisk_scan-<TAG>-<YYYY-MM-DD>.md`）+ 一张按盘分组的清理提案表。不存在「全盘一键清理」的路径，也没有默认盘符清单——盘符必须由扫描结果产生，不接受口头指定后直接删。

## 加载与执行约定

本技能按需加载：目录里只有 `SKILL.md`，启动时只登记 `name` / `description`，正文不读进上下文，只有被点名或明确要求全盘扫描时才读一次。

- 加载本技能 = **只授权扫描（L0）**，不授权删除，也不授权「先清一块盘试试」。删除必须在用户看过按盘分组的提案表并逐盘明确同意后执行。
- 扫描阶段严守只读：不删、不移动、不改属性、不改 ACL、不跑 `cleanmgr`、不跑 `dism /StartComponentCleanup`、不跑 `Optimize-Volume -ReTrim`（后两条是写操作，属 L2）。
- 清理阶段必须复述三道闸门：**核对校验 → 危险操作确认 → 人工最后授权**。跨盘场景再加一条：**每块盘单独授权**，C 盘的授权不覆盖 D 盘。
- 所有命令单行可复制、带盘符与上限；不含 `Remove-Item -Recurse` 通配、不含 `del /s /q`、不含 `format`、`diskpart clean`、`vssadmin delete shadows`。
- 权限不足（非管理员）照常扫描，读不到的区域写进「扫描盲区」，报错原文照贴；**不许用「未见异常」「空间充足」掩盖读不到**。
- 单卷扫不动就停那一卷（超时/报错），其它卷继续；报告里注明哪卷未覆盖、覆盖到第几层。`-Recurse` 无界遍历整块盘、不带 `-Depth` 的全盘 `Get-ChildItem`、`dir /s C:\` 都属于**伪只读**：看着不写盘，实际把磁盘 IO 打满、把会话拖死，本技能禁止。

## 一、全盘扫描（L0 只读）

### 0. 前置判定：先列卷，再谈扫

```powershell
# 固定磁盘（DriveType=3）：全盘扫描的对象
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
  Select-Object DeviceID, VolumeName, FileSystem, @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}, @{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}}

# 可移动/网络盘：只登记，默认不扫
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=4' | Select-Object DeviceID, DriveType, VolumeName
```

- 只对 `DriveType=3`（本地固定盘）做深度扫描；`DriveType=2`（U 盘/移动硬盘）、`DriveType=4`（网络映射）默认**只登记容量，不遍历**——它们要么慢到卡死，要么根本不是本机资产。
- 用户点名要扫移动盘时，先提醒「外接盘可能中途掉线，扫到的结果不完整」，并把该卷标为「未覆盖/部分覆盖」。
- 不是管理员：`Get-CimInstance` 仍可读容量；但 `C:\Windows` 深层、`System Volume Information`、其它用户目录会大面积权限失败，照实记盲区。

### 1. 硬上限（防卡死的第一道保险）

扫描前把上限写进报告抬头，全程按上限执行，不因「快扫完了」而放宽：

| 上限 | 默认值 | 说明 |
|---|---|---|
| `MAX_DEPTH` | 3 | 一级目录占用统计的递归深度；`C:\Windows` 这类深目录不再往下钻 |
| `TOPN` | 30 | 每卷大目录/大文件排行条数 |
| `MAX_ITEMS_PER_VOL` | 50000 | 单卷统计条目上限，达到即停该卷 |
| `VOL_TIMEOUT_SEC` | 180 | 单卷耗时上限，超时停止该卷 |
| `TOTAL_TIMEOUT_SEC` | 600 | 全盘总耗时上限，达到后剩余卷标「未覆盖」 |

- 达到任一上限都要在报告里写清「本卷只覆盖了前 N 层 / 前 N 项」。**不许把截断说成「扫描完毕」**。
- 全盘扫描比单盘慢一个量级，别用 `-Recurse` 无界遍历整个盘；按卷、按深度分批，每卷单独计时。

```powershell
$MAX_DEPTH = 3
$TOPN = 30
$MAX_ITEMS_PER_VOL = 50000
$VOL_TIMEOUT_SEC = 180
$TOTAL_TIMEOUT_SEC = 600

function New-ScanState {
  param([int]$TimeoutSec)
  @{
    Files = 0; Items = 0; Reparse = 0; Truncated = $false; TimedOut = $false
    Deadline = (Get-Date).AddSeconds($TimeoutSec)
    Errors = (New-Object System.Collections.ArrayList)
  }
}

function New-VolumeScanState {
  param([datetime]$TotalDeadline)
  $left = [int][Math]::Floor(($TotalDeadline - (Get-Date)).TotalSeconds)
  if ($left -le 0) {
    $s = New-ScanState -TimeoutSec 0
    $s.TimedOut = $true
    return $s
  }
  New-ScanState -TimeoutSec ([Math]::Min($VOL_TIMEOUT_SEC, $left))
}

function Get-BoundedFiles {
  param([string]$Root, [int]$MaxDepth = 3, [int]$MaxItems = 50000,
    [hashtable]$State, [switch]$EmitReparse)
  $stack = New-Object 'System.Collections.Generic.Stack[object]'
  $stack.Push([pscustomobject]@{ Path = $Root; Depth = 0 })
  while ($stack.Count -gt 0) {
    if ($State.TimedOut -or $State.Truncated) { break }
    if ((Get-Date) -ge $State.Deadline) { $State.TimedOut = $true; break }
    $node = $stack.Pop()
    try { $entries = @(Get-ChildItem -LiteralPath $node.Path -Force -ErrorAction Stop) }
    catch {
      [void]$State.Errors.Add(('{0}: {1}' -f $node.Path, $_.Exception.Message))
      continue
    }
    foreach ($e in $entries) {
      if ($State.TimedOut -or $State.Truncated) { break }
      if ((Get-Date) -ge $State.Deadline) { $State.TimedOut = $true; break }
      if ($State.Items -ge $MaxItems) { $State.Truncated = $true; break }
      $State.Items = $State.Items + 1
      if (($e.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        $State.Reparse = $State.Reparse + 1
        if ($EmitReparse) { $e }
        continue
      }
      if (-not $EmitReparse -and -not $e.PSIsContainer) {
        $State.Files = $State.Files + 1
        $e
      }
      if ($e.PSIsContainer -and (($node.Depth + 1) -lt $MaxDepth)) {
        $stack.Push([pscustomobject]@{ Path = $e.FullName; Depth = $node.Depth + 1 })
      }
    }
  }
}
```

- `New-ScanState` 每个探针创建一次；`New-VolumeScanState` 把单卷截止时间限制为 `min(单卷剩余预算, 全盘剩余预算)`，防止只按单卷超时导致总耗时失控。每卷都在 `$totalDeadline` 前开始，达到总时限的卷标「未覆盖」。
- `Get-BoundedFiles` 逐层枚举（不传 `-Recurse`），先判断 `ReparsePoint` 再决定是否下钻；`-EmitReparse` 只列出链接、不进入。`Reparse`、`Truncated`、`TimedOut`、`Errors` 必须带进报告。
- 底层单次目录枚举若在系统中长时间阻塞，PowerShell 不能强杀该调用；返回后检查截止时间并不再继续遍历。全盘统计不能改成无界递归或常驻后台扫描。

### 2. 容量与使用率总表（先给结论，再给明细）

```powershell
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  $used = $_.Size - $_.FreeSpace
  [pscustomobject]@{
    Drive    = $_.DeviceID
    Label    = $_.VolumeName
    TotalGB  = [math]::Round($_.Size/1GB,1)
    UsedGB   = [math]::Round($used/1GB,1)
    FreeGB   = [math]::Round($_.FreeSpace/1GB,1)
    FreePct  = if ($_.Size) { [math]::Round($_.FreeSpace/$_.Size*100,1) } else { $null }
  }
} | Sort-Object FreePct
```

- 余量 < 10% 或 < 20 GB 的卷在报告里标「紧张」；系统盘另标「系统盘」。
- 分区表里的「未分配空间」不是可清理空间，是布局问题；要动它属于分区分卷变更（L3），不在本技能内。

### 3. 每卷一级目录占用（`-Depth $MAX_DEPTH`）

```powershell
$vol = 'D:\'
$totalDeadline = (Get-Date).AddSeconds($TOTAL_TIMEOUT_SEC)
$volState = New-VolumeScanState -TotalDeadline $totalDeadline
Get-ChildItem $vol -Directory -Force -ErrorAction SilentlyContinue |
  Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 } |
  ForEach-Object {
    if ($volState.TimedOut -or $volState.Truncated) { return }
    $d = $_
    $files = @(Get-BoundedFiles -Root $d.FullName -MaxDepth $MAX_DEPTH -MaxItems $MAX_ITEMS_PER_VOL -State $volState)
    $s = $files | Measure-Object -Property Length -Sum
    [pscustomobject]@{ Path=$d.FullName; GB=[math]::Round($s.Sum/1GB,2); Files=$s.Count }
  } | Sort-Object GB -Descending | Select-Object -First $TOPN
[pscustomobject]@{ ScannedItems=$volState.Items; Files=$volState.Files; ReparseSkipped=$volState.Reparse;
  Truncated=$volState.Truncated; TimedOut=$volState.TimedOut; ErrorDirs=$volState.Errors.Count }
```

- `$volState` 必须跨该卷所有一级目录共享；输出状态行，截断/超时后不再扫后续目录，不能把截断值当完整总量。
- 系统盘扫这层时**排除 S3 区**（`Windows\WinSxS`、`Windows\System32`、`Windows\SysWOW64`、`Program Files\WindowsApps`、`System Volume Information`），否则又慢又只能得出一堆「不可动」的数字；这些区单独按 §二 的锁死口径说明即可。
- 非系统盘一级目录往往就是业务目录（`Projects`、`VMs`、`Media`、`Backup`）——**这类目录只统计、不判定**，定级交给 §二 的跨盘数据保护规则。

### 4. 全盘大文件排行（≥ 1 GB，Top 50；深度上限内）

```powershell
$totalDeadline = (Get-Date).AddSeconds($TOTAL_TIMEOUT_SEC)
$hits = @(); $scanLog = @()
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  $vol = $_.DeviceID + '\'
  $state = New-VolumeScanState -TotalDeadline $totalDeadline
  Get-BoundedFiles -Root $vol -MaxDepth $MAX_DEPTH -MaxItems $MAX_ITEMS_PER_VOL -State $state |
    Where-Object { $_.Length -ge 1GB } |
    ForEach-Object {
      $hits += [pscustomobject]@{ Volume=$vol; FullName=$_.FullName; GB=[math]::Round($_.Length/1GB,2); LastWriteTime=$_.LastWriteTime }
    }
  $scanLog += [pscustomobject]@{ Volume=$vol; ScannedItems=$state.Items; Files=$state.Files; ReparseSkipped=$state.Reparse;
    Truncated=$state.Truncated; TimedOut=$state.TimedOut; ErrorDirs=$state.Errors.Count }
}
$hits | Sort-Object GB -Descending | Select-Object -First 50
$scanLog
```

- 只覆盖每卷 `MAX_DEPTH` 层以内；更深的大文件不在这张表里，必须在扫描盲区写「深度截断」。每卷的条目上限、超时、重解析点与错误数都写入 `$scanLog`，报告不得省略。
- 全盘大文件清单是最容易引发误删的一张表：`*.vhdx`/`*.vmdk`/`*.qcow2` 是虚拟机磁盘、`*.mp4`/`*.mov` 是素材、`*.bak`/`*.zip` 可能是唯一备份。表里**只出现路径与大小，不出现「建议删除」列**。
- 排序后按卷分组呈现，不要混成一个 50 行大表让人误以为都该删。

### 5. 时间分布（判断「闲置」而非「无用」）

按卷统计最近修改时间落在 7 天 / 30 天 / 180 天 / 1 年以上 的文件数与占用：

```powershell
$totalDeadline = (Get-Date).AddSeconds($TOTAL_TIMEOUT_SEC)
$now = Get-Date
$buckets = [ordered]@{ '7d' = 7; '30d' = 30; '180d' = 180; '1y+' = 3650 }
$stateLog = @()
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  $vol = $_.DeviceID + '\'
  $state = New-VolumeScanState -TotalDeadline $totalDeadline
  $counts = @{}; $sizes = @{}
  foreach ($k in $buckets.Keys) { $counts[$k] = 0; $sizes[$k] = 0 }
  Get-BoundedFiles -Root $vol -MaxDepth $MAX_DEPTH -MaxItems $MAX_ITEMS_PER_VOL -State $state |
    ForEach-Object {
      foreach ($k in $buckets.Keys) {
        if ($_.LastWriteTime -ge $now.AddDays(-$buckets[$k])) {
          $counts[$k] = $counts[$k] + 1
          $sizes[$k] = $sizes[$k] + $_.Length
        }
      }
    }
  foreach ($k in $buckets.Keys) {
    [pscustomobject]@{ Volume=$vol; Bucket=$k; Files=$counts[$k]; SizeGB=[math]::Round($sizes[$k]/1GB,2) }
  }
  $stateLog += [pscustomobject]@{ Volume=$vol; ScannedItems=$state.Items; Files=$state.Files; ReparseSkipped=$state.Reparse;
    Truncated=$state.Truncated; TimedOut=$state.TimedOut; ErrorDirs=$state.Errors.Count }
}
$stateLog
```

- 桶为累计口径（7 天内的文件也会落在 30 天/180 天桶），只用于判断活跃度；每卷仍受深度、条目与超时上限约束，`Truncated`/`TimedOut` 的计数只能当下界。
- 「一年没改」不等于「可以删」：归档、素材母版、冷备都符合这个特征。时间分布只用于排序优先级，不构成删除理由。

### 6. 镜像与重复候选（跨盘去重的前提）

```powershell
# 虚拟化镜像清单（只读；仍受深度/条目/超时上限约束）
$totalDeadline = (Get-Date).AddSeconds($TOTAL_TIMEOUT_SEC)
$imageExt = @('.vhdx', '.vhd', '.vmdk', '.qcow2', '.vdi', '.ova')
$images = @(); $scanLog = @()
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  $vol = $_.DeviceID + '\'
  $state = New-VolumeScanState -TotalDeadline $totalDeadline
  Get-BoundedFiles -Root $vol -MaxDepth $MAX_DEPTH -MaxItems $MAX_ITEMS_PER_VOL -State $state |
    Where-Object { $imageExt -contains $_.Extension } |
    ForEach-Object {
      $images += [pscustomobject]@{ Volume=$vol; Name=$_.Name; FullName=$_.FullName;
        GB=[math]::Round($_.Length/1GB,2); LastWriteTime=$_.LastWriteTime }
    }
  $scanLog += [pscustomobject]@{ Volume=$vol; ScannedItems=$state.Items; Files=$state.Files; ReparseSkipped=$state.Reparse;
    Truncated=$state.Truncated; TimedOut=$state.TimedOut; ErrorDirs=$state.Errors.Count }
}
$images | Sort-Object GB -Descending
$scanLog

# 同名大文件（>=100MB）跨盘撞名，可能是重复拷贝
$images | Where-Object { $_.GB -ge 0.1 } | Group-Object Name | Where-Object Count -gt 1
```

- 撞名 + 同大小只说明「可能是同一份」，**不是**删除依据。去重要先确认哪份是活的（虚拟机是否注册、仓库是否在用），再走 `变更护栏.skill` 的变更单流程（移动而非删除优先）。
- 镜像枚举同样只覆盖前 `MAX_DEPTH` 层；`$scanLog` 的 `Truncated`/`TimedOut` 与更深路径必须写入扫描盲区，不要为追求覆盖率改成无界递归。

### 7. 重解析点与符号链接（防重复计数与死循环）

```powershell
$totalDeadline = (Get-Date).AddSeconds($TOTAL_TIMEOUT_SEC)
$vol = 'D:\'
$state = New-VolumeScanState -TotalDeadline $totalDeadline
Get-BoundedFiles -Root $vol -MaxDepth $MAX_DEPTH -MaxItems $MAX_ITEMS_PER_VOL -State $state -EmitReparse |
  Select-Object FullName, LinkType, @{n='Target';e={$_.Target}}
[pscustomobject]@{ ReparseSkipped=$state.Reparse; ScannedItems=$state.Items; Truncated=$state.Truncated;
  TimedOut=$state.TimedOut; ErrorDirs=$state.Errors.Count }
```

- 遍历必须跳过重解析点，否则 `C:\Users\...\AppData\Local\Application Data` 这类循环链接会把统计量翻几倍，甚至递归到超时。
- 用 `mklink /J` 迁走的目录在两处都出现，占用会被重复计算；报告里注明「目录由联接指向 X，占用不重复计入」。

### 8. 扫描盲区表（必须非空检查）

| 卷 | 路径/范围 | 原因 | 影响 |
|---|---|---|---|
| C: | `System Volume Information` | 拒绝访问（需 SYSTEM/管理员） | 卷影占用未知，容量按已知推 |
| C: | `C:\Users\*\AppData` 深层 | 深度上限 3 | 实际占用可能高于统计 |
| E: | 全卷 | 180s 超时，覆盖到第 2 层 | 该卷结论仅覆盖前两层 |

- 报告里**每块盘都要有一行覆盖状态**（完整 / 部分 / 未覆盖），不允许整份报告只写「未见异常」。

### 9. 数据价值类别标注（只标注，不判定）

扫描时就地给每个大目录打一个类别，方便后面分级：

| 类别 | 识别特征（只读判断） | 默认处理 |
|---|---|---|
| 项目仓库 | 含 `.git` / `.svn` / `package.json` / `*.sln` / `Cargo.toml` | 不进清理候选 |
| 虚拟机/模拟器镜像 | `*.vhdx`/`*.vmdk`/`*.qcow2`/`MuMu`/`Nox`/`LDPlayer` 目录 | 不进清理候选（S2） |
| 媒体素材 | 大比例 `*.mp4`/`*.mov`/`*.psd`/`*.raw`/`*.wav` | 不进清理候选 |
| 数据库 | `*.mdf`/`*.ndf`/`*.ldf`/`*.ibd`/`*.sqlite`/`*.db` | 不进清理候选 |
| 归档报告 | `host_info-*`、`archive\`、`*_report*.docx/.pdf` | 不进清理候选 |
| 备份 | `Backup`/`*.bak`/`*.wim`/`系统映像` | 不进清理候选 |
| 云同步 | `OneDrive`/`Dropbox`/`坚果云` | 不进清理候选（删本地=删云端） |
| 缓存/临时 | `Temp`/`cache`/`*.tmp`/`Installer` 旧包 | 才可进候选 |

## 二、S0–S3 分级、系统区锁死与跨盘保护

分级标准与主技能 `系统盘清理.skill` **完全一致**，不因「全盘」而放宽；下面只写全盘场景需要额外强调的部分。

### 1. 四级删除影响（沿用主技能）

| 级别 | 含义 | 典型对象 | 处理 |
|---|---|---|---|
| **S0** | 低危：常规临时与回收站 | `%TEMP%`、`C:\Windows\Temp`、各卷 `$Recycle.Bin`、明确过期的安装包/日志 | 可进候选，逐项确认后删 |
| **S1** | 中危：配置、缓存、个人/工作数据 | 浏览器/IDE/包管理器缓存、构建中间产物、用户目录非临时文件 | 逐项核对，说明影响后确认 |
| **S2** | 高危：影响软件或运行时 | `Program Files`、模拟器/虚拟机镜像、开发环境核心、安装缓存 | 不进一键批量，须说明重装/回滚成本 |
| **S3** | 强锁：系统区 | `WinSxS`、`System32`、`SysWOW64`、`WindowsApps`、引导/EFI/BCD、驱动仓库、系统还原/卷影、注册表 hive | 默认拒绝清理 |

### 2. 系统区锁死（全盘同样适用，五条不变）

1. `C:\Windows\WinSxS`、`C:\Windows\System32`、`C:\Windows\SysWOW64`、`C:\Windows\servicing`、`C:\Windows\Winsxs` 及其 8.3 短名（`WINSXS~1` 之类）与 `\\?\C:\...` 形式，一律按 S3 处理。
2. 引导相关：EFI 系统分区、`C:\Boot`、`C:\bootmgr`、`BCD` 存储、`Recovery` 分区内的 `WinRE.wim`——任何删除、移动、重建都属 L3 以上，不在本技能内。
3. `C:\Program Files\WindowsApps` 归系统应用商店管理，S3 锁死；不要用 `takeown` + `Remove-Item` 绕过。
4. `System Volume Information`（每卷各有一份）是卷影/索引存储，S3；只能 `vssadmin list shadowstorage` 只读核账，删除卷影属 L3。
5. `C:\Windows` 下只放开三处：`Temp`、`SoftwareDistribution\Download`、`Logs\CBS` 里的旧 cab；其余子目录一律 S3。

> 非系统盘（D:/E:/...）上如果出现 `Windows`、`Program Files`、`Boot`、`Recovery` 同构目录（双系统、系统迁移残留、WIM 展开目录），**按同样的 S3 口径处理**——盘符不是豁免理由。

### 3. 跨盘业务与个人数据保护（本技能的重点）

非系统盘默认按**数据盘**对待：上面放的多是项目代码、虚拟机/模拟器镜像、媒体素材、数据库、历史归档报告。以下清单**默认不纳入任何清理候选**，只能「统计 + 提示占用」，不能出现在「建议清理」列：

| 保护对象 | 典型形态 | 为什么不能清 |
|---|---|---|
| 项目仓库/工作区 | 含 `.git`、`node_modules` 之外还有未提交改动；`*.sln`、`Cargo.toml`、`go.mod` | 删缓存事小，删工作区事大；`node_modules` 可重建但也可能离线不可装 |
| 虚拟机/模拟器镜像 | `*.vhdx`、`*.vmdk`、`*.qcow2`、`MuMu`/`Nox`/`LDPlayer` 安装与镜像目录 | 镜像里是整台机器的数据，删了不可恢复（见 `蓝屏定因.skill` 对 VMM 驱动的处置口径） |
| 媒体素材库 | `*.mp4`、`*.mov`、`*.psd`、`*.raw`、`*.wav`、工程文件 | 母版常是唯一副本 |
| 数据库文件 | `*.mdf`、`*.ndf`、`*.ldf`、`*.ibd`、`*.sqlite`、`*.db` | 直接删文件＝库损坏 |
| 巡检报告与归档 | `host_info-*`、`fulldisk_scan-*`、`archive\`、`*_report*.docx/.pdf` | 是证据链，删了等于毁证 |
| 备份 | `Backup`、`*.bak`、`*.wim`、系统映像、`FileHistory` | 唯一的回滚手段 |
| 云同步目录 | `OneDrive`、`Dropbox`、坚果云、`Synology Drive` | 本地删除会同步删除云端 |
| 加密容器/虚拟磁盘 | VeraCrypt 容器、BitLocker 挂载卷、`*.iso` | 删了打开不了 |

- 判定口诀：**只有能明确说出「这是缓存/临时/过期产物，且能从公开源重建」的，才进候选**；说不清的，一律按保护对象只统计。
- 盘符不在 `DriveType=3` 名单、卷标陌生、或用户没提过的盘，**默认只读**，不产生任何删除建议。
- 用户说「这块盘随便清」时，仍然要给分级表；授权范围只放宽到 S0/S1，S2/S3 不动。

### 4. 定级示例（跨盘场景）

| 对象 | 级别 | 理由 |
|---|---|---|
| `C:\Windows\WinSxS` | S3 | 组件存储，删了系统更新/修复即废 |
| `D:\VMs\win11-dev.vhdx` | S2 | 虚拟机磁盘，含整机数据 |
| `E:\Projects\shop\.git` | S1（保护） | 版本库，未推送即唯一副本 |
| `E:\Projects\shop\node_modules` | S1 | 可重建，但离线环境不可装 |
| `F:\Downloads\*.exe`（360 天未动） | S1 | 安装包可重下，但可能是内部工具 |
| `D:\Temp\*.tmp` | S0 | 明确临时产物 |
| `E:\Backup\2025-11\*.bak` | S2（保护） | 备份，不进候选 |

## 三、清理阶段（按盘分组、逐盘授权）

### 1. 提案表（每块盘一张）

| 盘符 | 路径 | 级别 | 预估释放 | 影响范围 | 回滚/恢复 | 验证命令 | 数据类别 |
|---|---|---|---|---|---|---|---|
| C: | `C:\Windows\Temp\*.tmp` | S0 | 3.2 GB | 临时文件，进程可能重建 | 无需回滚 | `Get-ChildItem C:\Windows\Temp` | 缓存 |
| D: | `D:\Downloads\old-installers\` | S1 | 8.1 GB | 安装包，可重下 | 重下 | 目录已空 | 安装包 |

- 表里**每行必须带盘符**，禁止出现无盘符的相对路径。
- 预估释放量与扫描结果一致，不许估个大数。

### 2. 三道闸门（原文照搬，不简化）

**核对校验 → 危险操作确认 → 人工最后授权**。

- 核对校验：逐行核对路径存在、大小、级别、是否在保护清单内、是否有进程占用。
- 危险操作确认：用户明确说出「确认清理 X 盘 Y 路径」，不接受「都行」「你看着办」。
- 人工最后授权：一行一条命令执行，执行前再贴一次完整路径与盘符。

### 3. 执行与跳过记录

```powershell
# 单条执行，不带通配递归；先枚举再逐项删，失败即记 skipped
Get-ChildItem 'D:\Temp' -File -Force -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } | ForEach-Object {
    try { Remove-Item $_.FullName -Force -ErrorAction Stop; "deleted: $($_.FullName)" }
    catch { "skipped: $($_.FullName) - $($_.Exception.Message)" }
  }
```

- 占用中的文件（`The process cannot access the file`）跳过并计入 `skipped`，报告写「跳过 N 个，原因：被进程占用，进程名见 …」。
- 跨盘执行顺序：S0 全盘 → S1 单盘逐项。**不做「全盘 S1 批量」**。

### 4. 复验

```powershell
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,
  @{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}}
Get-Service | Where-Object Status -ne 'Running' | Select-Object Name, Status
Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddMinutes(-30)} -MaxEvents 30 |
  Where-Object LevelDisplayName -in 'Error','Warning' | Select-Object TimeCreated, Id, ProviderName
```

- 前后余量对比要写进报告；服务与事件日志异常要给出判断（是否由本次清理引起）。
- 清理后抽验关键路径可读：项目仓库能 `git status`、虚拟机目录能列出、报告能打开。

## 四、小白保护与开发者进阶

### 1. 默认给新手什么

- 只给 **S0 清单**（各卷 `Temp`、回收站、明确过期的安装包），并逐条写「删了会怎样、能不能恢复」。
- 明确告知：**非系统盘的数据默认不动**；要动必须一块盘一块盘确认。
- 不提供可直接粘贴的递归删除命令；`Remove-Item -Recurse -Force` 不出现。
- 提示先做备份：重要盘先 `robocopy` 到外接盘或用系统映像，再谈清理。

### 2. 给懂 Windows 的开发者/运维（受控）

- 占用定位：`WizTree` / `TreeSize Free`（只读）、资源监视器「磁盘」页、`handle.exe -p <pid>`、`RAMMap`（看 standby/working set，不产生删除）。
- 目录统计：用本技能 §一 的 `Get-BoundedFiles`（逐层、有深度/条目/超时上限、跳过重解析点），不要把 `Get-ChildItem -Recurse -File -Depth N` 当默认长任务；大批量用 `robocopy /L /NJH /NJS /NC /NS /BYTES /E` 只列不拷（`/L` 是只读列举）。
- 重解析点：`Get-ChildItem -Attributes ReparsePoint`、`fsutil reparsepoint query`。
- 卷影核账（只读）：`vssadmin list shadowstorage`、`vssadmin list shadows`。
- 组件存储核账（只读）：`dism /online /cleanup-image /analyzecomponentstore`；**`/StartComponentCleanup` 属 L2 写操作**，须走变更单。
- 虚拟化镜像：确认虚拟机是否已注册/能否重建，再谈压缩（`Optimize-VHD` 属 L3）。

### 3. 禁用清单（任何身份都不提供）

`format`、`diskpart clean`、`vssadmin delete shadows`、`Get-ChildItem C:\ -Recurse | Remove-Item`、`takeown /f /r` + 删除、`cipher /w`（覆写空闲区）、对 `System Volume Information`/`WinSxS`/`WindowsApps` 的任何写操作、对非系统盘根目录的通配删除。

## 五、落盘模板

文件名：`fulldisk_scan-<TAG>-<YYYY-MM-DD>.md`，`<TAG>` 用主机名或用户给的短标识。九节固定：

1. 结论（各盘余量一句话 + 最该先动的一处）
2. 卷容量总表（含紧张标记）
3. 分盘一级目录占用 Top N
4. 全盘大文件 Top 50（按盘分组）
5. 时间分布与闲置统计
6. 镜像/重复候选与重解析点
7. S0–S3 候选清单（按盘分组，含保护清单命中项）
8. 扫描盲区与覆盖状态（每盘一行）
9. 复验命令与留痕（清理后填）

归档：`python tools\md2docx.py --source <报告>.md --output <报告>.docx`，再用 Word COM 导 PDF（转换前后核对 SHA256）。注意 `tools\archive-host-info.ps1` 只认 `host_info-<TAG>-<DATE>` 命名，本技能的 `fulldisk_scan-*` 报告要用 `md2docx.py` 手动转，或在转换前显式改名并说明。

## 六、全盘场景的常见误判

- **「未分配空间」不是可清理空间**：那是分区布局，动它属于 L3 分区变更，与清理无关。
- **回收站每卷独立**：`D:\$Recycle.Bin` 与 `C:\$Recycle.Bin` 是两份，别只清 C 盘就宣布「回收站已清空」。
- **`System Volume Information` 每卷都有**：卷影/索引存储，S3；`vssadmin` 只可只读核账。
- **外接盘可能中途掉线**：扫到一半断开就标「部分覆盖」，别拿不完整数据下结论。
- **OneDrive 占位文件删本地＝删云端**：同步目录一律按保护对象处理。
- **`WinSxS` 看着几十 GB，实际可回收量远小于目测**：`analyzecomponentstore` 的「可回收」才是参考值，且清理属 L2。
- **镜像「同名同大小」不等于重复**：虚拟机快照链里每层都可能同名，删任一层都会毁整条链。
- **深度上限截断的统计不能当总数**：报告必须写明覆盖到第几层，必要时分卷补扫（仍受上限约束）。

---

## C 类混合映射（specialized）

本轮源码核对显示，本技能以 `DriveType=3` 多卷有界扫描、逐卷预算与逐卷覆盖状态、S0–S3 删除影响分级、跨盘数据保护、按盘分组提案和逐盘授权为主体，符合治理规范的 **C 类混合映射 / `specialized`** 方向。分类和模板类型的最终确认仍由项目负责人决定；本节只补入口、状态、风险和证据映射，保留全部专用主体及其原有命令、预算、分级、锁死、保护清单与授权边界，不改写为 `standard-12`，不新增 G0–G8、命令、阈值、自动清理或技能依赖。

- **入口与范围**：仅在用户显式点名或明确要求「全盘扫描 / 多盘清理 / 磁盘空间画像」时加载；加载仅授权 L0 扫描。主技能为 `ops-win-sysdisk-clean`，本技能是阶段二附属，两者为主从关系而非替代关系。默认仅对 `DriveType=3` 本地固定盘做深度扫描；`DriveType=2/4` 默认只登记容量、不遍历；用户点名移动盘时按原文提示掉线风险并注明未覆盖/部分覆盖。
- **等级命名空间**：`S0–S3` 是删除影响与确认分级，不是动作风险 `L0–L4`，也不是八状态；容量“紧张”、覆盖状态（完整/部分/未覆盖）和清理提案同样不是八状态。原文明确标注的 L 级保持原值；普通清理动作的通用 `S0–S3 ↔ L0–L4` 映射未获批准，不自行换算，不新增授权规则。

### C.1 逐卷检查项、状态与证据记录

- 需要按检查项呈现的卷枚举、逐卷扫描、覆盖状态、扫描盲区与清理后复验等结果，使用治理规范的八个主状态之一：`正常`、`异常`、`不确定`、`未检查`、`无权限`、`不适用`、`工具缺失`、`超时或部分完成`。每个检查项有且仅有一个主状态。
- 每个卷的检查项独立记录主状态，不能用一卷的结果替代另一卷；跨卷汇总只有在所有适用卷均完整执行且无异常时才能汇总为正常。某卷未完成、无权限、工具缺失、未检查或证据不足时，不得借其他卷的结果汇总为正常；各卷分别保留“完整/部分/未覆盖”的覆盖状态。
- 另以原因标签说明超时、部分完成、已发现异常、具体权限或工具缺口；发现事实独立保留并计数；验证覆盖独立记录。`未验证` 是验证覆盖标记，不是第九种状态，也不参与八状态计数。
- 单个原子检查同时有多个阻断原因时沿用默认的 `无权限 > 工具缺失`，其他阻断优先级不新增。`不适用` 须有前提或环境证据，不作为失败、无权限、工具缺失或异常的兜底。
- `Truncated`/`TimedOut` 是原扫描控制标志。某卷已发起但被截断或超时，主状态使用 `超时或部分完成`，同时保留原标志、已扫描范围和覆盖状态；其他卷继续执行。因当前扫描阶段预算耗尽而未开始的卷记为 `未检查`，并注明具体扫描阶段及该阶段预算耗尽；不得写成正常或完整覆盖。
- `DriveType=2/4` 的默认“只登记不遍历”是范围登记，不是深度扫描已完成。用户点名移动盘后若发生掉线、超时或部分读取，按实际原因记录状态和部分覆盖，不得写成完整覆盖；`不适用` 仅在具备前提或环境证据时使用。
- **目录访问/枚举错误与覆盖状态**：`Get-BoundedFiles` 在目录枚举异常时捕获、把路径与异常消息记入 `$State.Errors` 后继续其他目录（原文第 101–105 行）；扫描流程继续不等于检查覆盖完整。映射必须保留错误路径、可获得的原始错误信息和错误总数（报告中的 `ErrorDirs` 仅给数量，不能替代错误明细）；不得把所有目录访问错误都记为权限问题，权限拒绝、路径异常和其他枚举失败必须按实际原因分别登记。权限拒绝的检查项使用 `无权限`；其他枚举失败不得记为 `正常`，按其证据用 `异常` 或 `不确定`（无法判断影响时保留待决）；发生部分枚举成功时该卷覆盖状态只能记 `部分`，完全不能枚举时记 `未覆盖`，不得因为函数继续执行而把该卷列为完整覆盖。此映射不修改原扫描函数或错误处理实现；异常与超时/中断并存时的唯一主状态优先级仍属项目负责人未决事项，不自行补定。
- 原技能没有为目录大小、剩余空间或 S 级设置新的统一异常阈值；本映射不新增阈值，不把容量“紧张”、目录大小、S 级或覆盖状态直接填成 `异常`。原有“紧张”标记（余量 < 10% 或 < 20 GB）仍按原文使用，不等同于八状态。
- 清理执行结果保留原文的“成功/跳过/原因”，不作为检查项主状态；清理后的复验检查项按本节八状态记录。异常与超时/中断同时发生时的唯一主状态优先级仍是项目负责人未决事项；本节不自行设定优先级，不将该组合写成正常，并保留已确认异常事实与中断/超时原因。
- 证据至少记录来源主机、用户/是否管理员、时间、卷符与路径、文件系统/卷类型（可得时）、命令或数据源、退出状态、`MAX_DEPTH`/`TOPN`/`MAX_ITEMS_PER_VOL`/`VOL_TIMEOUT_SEC`/`TOTAL_TIMEOUT_SEC`、`ScannedItems`/`Files`/`ReparseSkipped`/`Truncated`/`TimedOut`/`ErrorDirs`、覆盖状态和原始证据位置；保留原报告的九节固定顺序。清理记录另保留每盘提案表的盘符、路径、级别、预估释放、影响范围、回滚/恢复、验证命令、数据类别，以及三道闸门确认结果、逐盘授权、逐项执行和复验结果。

### C.2 入口阶段、逐卷范围与 S0–S3 / 动作风险边界

| 阶段/入口 | 原文授权与允许内容 | 与状态、风险的关系 |
|---|---|---|
| 加载与卷枚举（只读入口） | 仅用户显式点名或明确要求全盘扫描时加载；加载只授权 L0 扫描。默认枚举 `DriveType=3` 固定盘，`DriveType=2/4` 仅登记容量、不遍历；非管理员读不到的区域记盲区（原文第 24–31、37–48 行） | 卷枚举和深度扫描检查项按 C.1 记八状态；默认未深度扫描的非固定盘只作范围登记，不写成正常；扫描动作等级原文为 L0。 |
| 逐卷有界扫描 | 每卷共享 `MAX_DEPTH=3`、`TOPN=30`、`MAX_ITEMS_PER_VOL=50000`、`VOL_TIMEOUT_SEC=180` 和 `Get-BoundedFiles`；`TOTAL_TIMEOUT_SEC=600` 由多个扫描阶段分别建立 `$totalDeadline`（原文第 155、177、203、237、265 行），同一阶段的各卷共用该阶段截止时间，不同阶段各自重新起算，不是整份报告共享一个 600 秒总预算；单卷超时或触发原有扫描停止条件时，仅停止当前卷，其他卷继续；普通目录枚举错误按 C.1 保留错误证据，并依原有实现继续处理其他目录；每卷独立输出状态与覆盖（原文第 50–130 行） | 每卷检查项独立主状态；实际截断/超时用 `超时或部分完成`，该扫描阶段截止时间前未开始的卷用 `未检查`；不可将各卷状态互相覆盖或把部分覆盖卷并入正常。 |
| S0–S3、跨盘保护与逐盘提案 | S0–S3 沿用主技能同口径，不放宽；系统区/引导区/卷影等按 S3 锁死；非系统盘的仓库、镜像、媒体、数据库、归档、备份、云同步目录默认不进候选；每块盘一张提案表，每行带盘符（原文第 222–269、302–360 行） | `S0–S3` 是删除影响分级，不是八状态或动作 L 级；S3 锁死、跨盘不得合并授权、盘符不得省略、保护清单和逐盘提案原样保留；不以 `S0` 等标签代替授权。 |
| 三道闸门、逐盘授权与清理 | 核对校验 → 危险操作确认 → 人工最后授权；每块盘单独授权，C 盘授权不覆盖 D 盘；先枚举，再逐项删除；被占用文件跳过并记原因；S0 全盘 → S1 单盘逐项，不做全盘 S1 批量；保留原文禁用清单（原文第 28、356–388、421–423 行） | 清理执行结果保留成功/跳过/原因，不作为八状态；每盘授权不得复用，不得用逐项或跨盘授权绕过 S3 锁死；普通清理删除的通用 S↔L 对照未获批准，不自行推定。 |
| 清理后复验与归档 | 清理后核对各盘前后余量、服务状态、系统错误事件和关键路径可读；归档用 `tools\md2docx.py`，并注意 `tools\archive-host-info.ps1` 的命名限制（原文第 390–419、439 行） | 复验检查项可按 C.1 记八状态；历史 W-09 证据不作为本轮复验。归档工具仅作可选出口，不构成扫描/清理前置依赖。 |

原文明示的动作风险等级保持原值，不由 `S` 级换算：

- 加载/扫描为只读：只授权 L0（原文第 26 行）。
- `dism /online /cleanup-image /StartComponentCleanup` 与 `Optimize-Volume -ReTrim` 在扫描禁跑项中被标为写操作、L2（原文第 27、418 行）；`cleanmgr` 在同一禁跑列表中出现，原文该句未为其单独标注 L2。
- 未分配空间的分区分卷变更、`Optimize-VHD`、系统/引导/恢复分区或卷影删除属于 L3 或以上（原文第 149、318–320、419、443 行）；原文没有给出普通删除动作的完整 L 级对照表，也不新增 L4 判定。

`S0–S3` 与 `L0–L4` 的通用对应关系仍未获批准，标记为**待项目负责人确认**；本节不把 S 级等价换算为 L 级，不新增自动清理或授权规则，清理仍按原文逐盘授权和三道闸门执行。

### C.3 依赖、交接与验证边界

- **已确认主从引用**：`ops-win-sysdisk-clean` 是主技能（原文第 3、12 行）；`系统盘清理.skill` 在第 12 行与主技能 slug 明确并列，属已确认的原文别名。该关系是步骤二附属技能的主从关系，不是运行时调用。
- **未解析别名**：`变更护栏.skill`（原文第 18、259 行）和 `蓝屏定因.skill`（原文第 332 行）在本文件中没有给出对应完整 slug；不擅自认定为 `ops-change-safety` 或其他技能，保留为待核实路由引用。三道闸门是本技能内部安全不变量，不等同于已确认的技能间依赖。
- **可选工具引用**：`tools\md2docx.py` 与 `tools\archive-host-info.ps1` 在原文第 439 行出现，二者在仓库中存在；它们是报告归档出口，不是扫描或清理的前置依赖，且原文已说明 `archive-host-info.ps1` 的命名不适用于 `fulldisk_scan-*`。其余容量/事件/磁盘/句柄命令属于 Windows/PowerShell 或外部系统工具能力，不构成技能间静态依赖。
- **入向引用（只读检索结果）**：`OPSskill/win/ops-win-storage-manager/SKILL.md:26,38,50,506` 与 `OPSskill/win/ops-win-update-rescue/SKILL.md:432` 提到本技能作为容量清理/空间画像分流对象；它们是外部文件的入向引用，不是本技能的静态依赖，修改本技能时应纳入回归。
- **脱敏与隐私**：本技能没有专用 `redact` 过滤器；不得把 Linux host 的 `redact` 实现变为 Windows 技能的统一要求。按治理规范的通用目标，不记录凭据、令牌、密钥或无关隐私；本映射不新增敏感数据读取。
- **历史测试证据（非本轮测试）**：本技能没有独立 `docs/win-fulldisk-clean-test-matrix.md`。W-09 的 `W-CLEAN-01`（2026-12-25，Windows 10 Enterprise LTSC 2019 10.0.17763 x64，管理员 PowerShell 5.1，实际快照 `pre-win-update-rescue`，无 W-09 专用快照，存在快照偏差）从本技能提取函数块，验证了现有预算常量、有界扫描、条目上限截断、超时、重解析点不进入目标及错误记录；源文件哈希 `64D5C467EA4184D79E3C77BBC505069E80EE446E2B17621E5203921762C033F3` 与修改前本文件一致。该验证为函数级补充证据，未执行实际清理，未验证真实多卷扫描、逐盘授权、跨盘隔离或恢复流程，不构成独立矩阵或全量动态测试 PASS。阶段 1 登记为“已执行（W-09 补充）/ 受限通过”，Windows 11、Windows Server、移动/网络盘和其他文件系统边界未覆盖。
- 本轮只进行静态源码核对和模板映射，不启动 VM、不执行新的动态测试或真实清理，不将 W-09 历史证据写成当前重测结果。

### C.4 既有实现缺陷登记（本轮不修复）

以下缺陷存在于原始 450 行技能主体，本轮仅登记，不修改原命令、函数、变量、阈值、清理策略或模板分类，也不表示已经修复；后续修复需另行规划、授权和验证。

| 缺陷编号 | 实际表现 | 影响 | 本轮处理 |
|---|---|---|---|
| 2B-I01 | 时间分布桶将 `1y+` 定义为 `3650` 天（原文第 205 行），第 215 行按 `$now.AddDays(-$buckets[$k])` 判断 `LastWriteTime`，因此 `1y+` 实际为最近 3650 天的累计桶；不是“一年以上未修改”。 | `1y+` 桶会把近十年内修改的文件计入，不能作为一年以上未修改文件的分类依据；与第 200 行“1 年以上”的说明不一致，可能误导目录活跃度判断。 | 仅登记，留待后续独立修复。 |
| 2B-I02 | `$totalDeadline = (Get-Date).AddSeconds($TOTAL_TIMEOUT_SEC)` 在每个扫描阶段分别重建：每卷一级目录（第 155 行）、全盘大文件（第 177 行）、时间分布（第 203 行）、镜像与重复候选（第 237 行）、重解析点（第 265 行）各自重新起算。 | 不是整份报告共享一个 600 秒预算；多个阶段累计可能超过声明的 `TOTAL_TIMEOUT_SEC=600`，报告抬头的总耗时上限不能按单一整轮预算理解。 | 仅登记；C.2 同步如实描述预算作用范围，原代码和阈值未修改。 |
| 2B-I03 | 每卷一级目录统计先用 `Get-ChildItem $vol -Directory` 枚举（原文第 157 行），再对每个目录调用 `Get-BoundedFiles`（第 162 行）；根目录一级目录条目没有经过 `Get-BoundedFiles` 的 `$State.Items` 计数，未完整纳入 `MAX_ITEMS_PER_VOL`。 | 根目录项很多时，条目上限不能完整约束一级目录枚举工作量，`ScannedItems` 也不包含这部分枚举；扫描耗时和实际工作量的上限保障存在缺口。 | 仅登记，留待后续独立修复。 |
