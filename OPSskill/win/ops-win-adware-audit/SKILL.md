---
name: ops-win-adware-audit
description: "Windows 主机弹窗广告、捆绑推广、卸载残留、浏览器主页/快捷方式被劫持时的排查流程：先给大白话结论，再给可复核证据；默认做 L0 侦察，源码可确认的读取、运行时待核实能力与禁止动作分开标注，结果默认脱敏且不自动写入报告，清理和修改必须定级并走三道闸门。用于「电脑老弹广告 / 一堆没装过的软件 / 卸载卸不干净 / 主页被改 / 快捷方式变样」。"
---

# 流氓清道夫：广告、捆绑与劫持的只读侦察

## 何时用

用户说出下面任一类意思，先按本技能做侦察：

- 「电脑老弹窗」「右下角老弹广告」「浏览器自己开网页」
- 「多了好多我没装的软件」「装一个来了五个」
- 「卸载了还在」「卸载按钮是灰的」「卸载跳到网页」
- 「主页被改了」「搜索引擎变了」「桌面快捷方式图标不对」
- 「打开浏览器先跳一个导航页」

## 加载与执行约定

- **默认只做 L0 侦察，但“只读”必须按源码性质核实**：注册表读取、Windows 事件日志读取、目录元数据枚举、CIM/WMI 查询、计划任务/服务查询、`Get-AuthenticodeSignature`、`WScript.Shell`/`CreateShortcut`、浏览器配置读取等，在第 4 节逐个标明“源码可确认读取 / 运行时副作用待核实 / 可能涉及联网或外部服务 / 禁止在 L0 执行”。不得仅凭命令名称就宣称全量只读；侦察阶段不卸载、不禁用、不删文件、不改主页、不修改配置。
- **不提供完整进程枚举**：本技能没有 `Get-Process`、`Win32_Process` 等进程清单采集链，不把本技能描述成“查进程”。需要进程树/父链时使用相邻技能的文本交接，不在本技能内扩大采集。
- **按需加载**：本技能不预读正文，用户没提这类困扰时不主动加载；触发词见上方「何时用」。
- **线索 ≠ 定罪**：本技能产出的是「可疑清单」，不是判决书。用户自己装的冷门工具、合法软件的无签名组件、公司 IT 推送的软件，都可能是 🟡 而不是 🔴。判定三档见第一节末。
- **写入一律走三道闸门**：`核对校验 → 危险操作确认 → 人工最后授权`，并按 L1–L4 定级（见第二节）。停下等用户明确说「执行」才算授权。
- **未核查到的位置必须写成盲区**：没测的、测不了的（需要管理员、需要重启、需要联网），照实写「盲区：……」，不许用「未见异常」代替。
- **结论先行**：第一句给普通人能听懂的话（比如「广告来自三个常驻推广程序，其中两个是本月装的」），再附证据表与命令。
- **预算分三类记录**：记录数量、子项候选数量和执行工作量不是同一类上限；只有源码中确实存在的计数/截断才写成已实现硬上限，注释、规划数字与“本轮建议”不得冒充运行时保证。详见第 4 节。
- **三种口径不混用**：检查记录的主状态用八状态；🟢/🟡/🔴 只表示线索强度；L1–L4 与三道闸门只约束处置动作。详见第 5 节。
- **报告默认不落盘**：L0 只输出脱敏后的会话结果；本技能默认不创建或写入报告文件，用户自行决定是否保存及保存位置（详见第七节）。

## 一、L0 只读侦察链

本节各命令是只读侦察的源码级操作清单；运行时性质、预算、检查记录和脱敏规则见第 4–9 节。没有源码证据的运行时性质写 `[待核实]`，没有实现的预算写 `[待实现]`，不得当作已具备能力。

### 0. 展示前脱敏辅助（只做字符串处理）

先定义以下函数（只处理字符串，不访问系统、网络或文件）；后续各小节只在输出对象中使用它们的返回值。原始路径、命令、参数、浏览器配置值和账户名只用于本地判断，不得直接进入默认展示表、检查记录或九节报告。

```powershell
function Limit-AdwareLabel {
  param([string]$Value, [int]$Max = 80)
  if ([string]::IsNullOrWhiteSpace($Value)) { return '（空）' }
  $s = $Value
  $s = $s -replace '(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}', '<邮箱>'
  $s = $s -replace '(?i)https?://[^\s''"]+', '<URL>'
  $s = $s -replace '(?i)([A-Z]:\\Users\\)[^\\]+', '$1<用户>'
  $s = $s -replace '(?i)(%USERPROFILE%\\)[^\\]+', '$1<用户>'
  $s = $s -replace '(?i)S-1-5-[0-9-]+', '<SID>'
  if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) + '…[截断]' }
  return $s
}

function Get-AdwarePathKind {
  param([string]$Value)
  $p = [string]$Value
  if ([string]::IsNullOrWhiteSpace($p)) { return '（空）' }
  if ($p -match '(?i)^\\\\') { return 'UNC/网络路径（已去标识化）' }
  if ($p -match '(?i)^%TEMP%\\|\\Temp\\') { return 'Temp 目录（路径已隐藏）' }
  if ($p -match '(?i)^%APPDATA%\\|\\AppData\\Roaming\\') { return 'AppData Roaming（路径已隐藏）' }
  if ($p -match '(?i)^%LOCALAPPDATA%\\|\\AppData\\Local\\') { return 'AppData Local（路径已隐藏）' }
  if ($p -match '(?i)^%USERPROFILE%\\|^[A-Z]:\\Users\\') { return '用户目录（路径已隐藏）' }
  if ($p -match '(?i)^[A-Z]:\\Program Files \(x86\)\\') { return 'Program Files (x86)（路径已隐藏）' }
  if ($p -match '(?i)^[A-Z]:\\Program Files\\') { return 'Program Files（路径已隐藏）' }
  if ($p -match '(?i)^[A-Z]:\\ProgramData\\') { return 'ProgramData（路径已隐藏）' }
  if ($p -match '(?i)^[A-Z]:\\Windows\\') { return 'Windows 目录（路径已隐藏）' }
  if ($p -match '(?i)^[A-Z]:\\') { return '其他本地盘（路径已隐藏）' }
  return '路径类别未定（路径已隐藏）'
}

function Get-AdwareAccountKind {
  param([string]$Value)
  $s = [string]$Value
  if ([string]::IsNullOrWhiteSpace($s)) { return '（未提供）' }
  if ($s -match '(?i)^(NT AUTHORITY\\)?(SYSTEM|LOCAL SYSTEM)$') { return '系统账户（LocalSystem）' }
  if ($s -match '(?i)^(NT AUTHORITY\\)?LOCAL SERVICE$') { return '系统账户（LocalService）' }
  if ($s -match '(?i)^(NT AUTHORITY\\)?NETWORK SERVICE$') { return '系统账户（NetworkService）' }
  if ($s -match '(?i)^NT SERVICE\\') { return '虚拟服务账户（名称隐藏）' }
  if ($s -match '\\') { return '域/本地账户（名称隐藏）' }
  if ($s -eq '.') { return '默认登录账户（未展开）' }
  return '账户（名称隐藏）'
}

function Get-AdwareFlags {
  param([string]$Value)
  $t = [string]$Value
  if ([string]::IsNullOrWhiteSpace($t)) { return '（空）' }
  $f = @()
  if ($t -match '(?i)https?://') { $f += '含URL' }
  if ($t -match '(?i)^\\\\') { $f += 'UNC/网络路径' }
  if ($t -match '(?i)\brundll32(?:\.exe)?\b') { $f += 'rundll32入口' }
  if ($t -match '(?i)\bmsiexec(?:\.exe)?\b') { $f += 'MSI入口' }
  if ($t -match '(?i)\buninst\w*\.exe\b') { $f += '厂商卸载器' }
  if ($t -match '(?i)(^|\s)(/S|/silent|-silent|/quiet|-quiet|/qn)\b') { $f += '含静默参数' }
  if ($t -match '(?i)\.(cmd|bat|vbs|js|ps1|hta)\b') { $f += '脚本入口' }
  if ($t -match '(?i)\\Temp\\') { $f += '含Temp路径' }
  if ($t -match '(?i)\\AppData\\') { $f += '含AppData路径' }
  if ($t -match '(?i)\\ProgramData\\') { $f += '含ProgramData路径' }
  if ($t -match '\s') { $f += '含参数' }
  $f += ('长度{0}' -f $t.Length)
  return ($f -join '；')
}

function Get-AdwareLeaf {
  param([string]$Value)
  $p = [string]$Value
  if ([string]::IsNullOrWhiteSpace($p)) { return '（空）' }
  try { $leaf = [System.IO.Path]::GetFileName($p) } catch { $leaf = '' }
  if ([string]::IsNullOrWhiteSpace($leaf)) { return '（文件名无法解析）' }
  return Limit-AdwareLabel $leaf 60
}

function Get-AdwareSignerLabel {
  param([string]$Subject)
  if ([string]::IsNullOrWhiteSpace($Subject)) { return '（无）' }
  # 仅把主题中显式 O= 属性作为组织标识；CN 可能包含自然人姓名，不回退到 CN。
  $m = [regex]::Match($Subject, '(?i)(?:^|,\s*)O=([^,]+)')
  if ($m.Success) {
    $org = Limit-AdwareLabel $m.Groups[1].Value.Trim() 60
    if (-not [string]::IsNullOrWhiteSpace($org) -and $org -ne '（空）') { return ('O=' + $org) }
  }
  return '（证书主题已隐藏）'
}
```

### 1. 近期安装与静默安装痕迹（时间窗 60 天，记录上限 60 条）

先回答「最近装了什么」。卸载入口是唯一可信的软件清单来源，比开始菜单可靠。本小节只读注册表；访问失败可见并须记录为对应状态。原始 `InstallLocation` / `UninstallString` 只在内存中判断，默认显示脱敏后的路径类别与入口特征：

```powershell
$cut = (Get-Date).AddDays(-60)
$keys = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Get-ItemProperty $keys -ErrorAction Continue |
  Where-Object { $_.DisplayName -and $_.InstallDate } |
  ForEach-Object {
    $d = $null
    [void][datetime]::TryParseExact($_.InstallDate,'yyyyMMdd',$null,'None',[ref]$d)
    [pscustomobject]@{
      Installed = $d
      Name = (Limit-AdwareLabel $_.DisplayName 80)
      Publisher = (Limit-AdwareLabel $_.Publisher 64)
      Version = (Limit-AdwareLabel $_.DisplayVersion 40)
      LocationKind = (Get-AdwarePathKind $_.InstallLocation)
      UninstallFlags = (Get-AdwareFlags $_.UninstallString)
      Hive = ($_.PSPath -replace '^.*Uninstall\\','')
    }
  } | Where-Object { $_.Installed -and $_.Installed -ge $cut } |
  Sort-Object Installed -Descending | Select-Object -First 60 | Format-Table -Wrap
```

静默安装的四类痕迹（每条都限量）：

```powershell
# ① 安装日志残留（近 30 天，最多 40 条）——MsiInstaller 11707 装成功 / 11724 卸成功
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='MsiInstaller';
  Id=11707,11724; StartTime=(Get-Date).AddDays(-30)} -MaxEvents 40 -ErrorAction Continue |
  Select-Object TimeCreated, Id, @{n='MsgLength';e={ if ($_.Message) { $_.Message.Length } else { 0 } }} |
  Format-Table -Wrap

# ② Program Files 下最近 30 天新增的目录（两个固定根合并后最多 30 条；只显示根类别和末级名称）
Get-ChildItem 'C:\Program Files','C:\Program Files (x86)' -Directory -ErrorAction Continue |
  Where-Object { $_.CreationTime -gt (Get-Date).AddDays(-30) } |
  Sort-Object CreationTime -Descending | Select-Object -First 30 CreationTime, @{n='PathKind';e={Get-AdwarePathKind $_.FullName}},
  @{n='Leaf';e={Limit-AdwareLabel $_.Name 60}} | Format-Table -Wrap

# ③ 用户目录里自建的「软件目录」（推广程序最爱这里，免管理员；$env:LOCALAPPDATA 与 $env:APPDATA 两个固定根合并后最多 30 条）
Get-ChildItem "$env:LOCALAPPDATA","$env:APPDATA" -Directory -ErrorAction Continue |
  Where-Object { $_.CreationTime -gt (Get-Date).AddDays(-30) } |
  Sort-Object CreationTime -Descending | Select-Object -First 30 CreationTime, @{n='PathKind';e={Get-AdwarePathKind $_.FullName}},
  @{n='Leaf';e={Limit-AdwareLabel $_.Name 60}} | Format-Table -Wrap

# ④ 安装包残骸（%TEMP% 下 setup*/install*，最多 30 条；只显示路径类别和末级名称）
Get-ChildItem "$env:TEMP" -File -ErrorAction Continue |
  Where-Object { $_.Name -match '^(setup|install|update).*\.(exe|msi|tmp)$' } |
  Sort-Object LastWriteTime -Descending | Select-Object -First 30 LastWriteTime,
  @{n='PathKind';e={Get-AdwarePathKind $_.FullName}}, @{n='Leaf';e={Limit-AdwareLabel $_.Name 60}}, Length |
  Format-Table -Wrap
```

判定要点（写进表里，不写结论词）：

| 特征 | 含义 |
|---|---|
| 无 `Publisher`、`DisplayName` 含「安全 / 卫士 / 助手 / 加速 / 清理 / 极速浏览器」 | 推广类常见命名，需核查 |
| `UninstallString` 指向 `rundll32`、临时目录、或一个自带的 `uninst*.exe` 而非系统卸载 | 卸载链被厂商接管，常弹挽留页 |
| `InstallLocation` 在 `%LOCALAPPDATA%` 下且无版本信息 | 免管理员安装，静默推广首选位置 |
| 安装日期与用户记忆不符（用户说没装） | 最强线索之一，但仍需签名与行为佐证 |
| 同一发布者 30 天内出现 3 个以上不同名字 | 「一拖多」套路特征 |

### 2. 自启项、计划任务与服务（签名是判据，不是名字）

自启是推广程序保命的地方。先列全，再对可疑项批量验签：

```powershell
# ① 传统自启（Run/RunOnce 三处 + 启动文件夹）；注释曾写上限 80，当前未实现计数/截断
Get-CimInstance Win32_StartupCommand -ErrorAction Continue |
  ForEach-Object {
    [pscustomobject]@{
      Name = (Limit-AdwareLabel $_.Name 80)
      Location = (Limit-AdwareLabel $_.Location 60)
      UserKind = (Get-AdwareAccountKind $_.User)
      CommandKind = (Get-AdwarePathKind $_.Command)
      CommandFlags = (Get-AdwareFlags $_.Command)
    }
  } | Format-Table -Wrap

# ② 第三方计划任务（排除 \Microsoft\ 系统任务），输出上限 60
Get-ScheduledTask -ErrorAction Continue |
  Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
  ForEach-Object {
    $a = $_.Actions | Select-Object -First 1
    [pscustomobject]@{
      Task = (Limit-AdwareLabel $_.TaskName 80)
      Path = (Limit-AdwareLabel $_.TaskPath 80)
      State = $_.State
      AuthorPresent = if ([string]::IsNullOrWhiteSpace($_.Author)) { '否' } else { '是' }
      ExecKind = (Get-AdwarePathKind $a.Execute)
      ExecLeaf = (Get-AdwareLeaf $a.Execute)
      ArgsFlags = (Get-AdwareFlags $a.Arguments)
      Trigger = ($_.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ','
    }
  } | Select-Object -First 60 | Format-Table -Wrap

# ③ 非 Windows 目录下的自启服务，输出上限 60
Get-CimInstance Win32_Service -ErrorAction Continue |
  Where-Object { $_.PathName -notmatch '(?i)\\Windows\\' } |
  ForEach-Object {
    [pscustomobject]@{
      Name = (Limit-AdwareLabel $_.Name 60)
      DisplayName = (Limit-AdwareLabel $_.DisplayName 80)
      State = $_.State
      StartMode = $_.StartMode
      StartNameKind = (Get-AdwareAccountKind $_.StartName)
      PathKind = (Get-AdwarePathKind $_.PathName)
      PathFlags = (Get-AdwareFlags $_.PathName)
    }
  } | Select-Object -First 60 | Format-Table -Wrap

# ④ 对上面的可疑清单批量验签（源码只声明“不超过 40 条”，未实现强制截断；见第 4 节）
$exe = @('C:\path\to\a.exe','C:\path\to\b.exe')   # 由调用方填入上一步筛出的路径
$exe | Where-Object { Test-Path $_ } | ForEach-Object {
  $s = Get-AuthenticodeSignature $_ -ErrorAction Continue
  [pscustomobject]@{
    File = (Get-AdwareLeaf $_)
    FileKind = (Get-AdwarePathKind $_)
    Status = $s.Status
    Signer = if ($s.SignerCertificate) { Get-AdwareSignerLabel $s.SignerCertificate.Subject } else { '（无）' }
  }
} | Format-Table -Wrap
```

`Get-AuthenticodeSignature` 的 `Status` 只看这几个值，别自己编：`Valid`（签名有效）/ `NotSigned`（无签名）/ `UnknownError`（证书链有问题）/ `HashMismatch`（文件被改过，**最可疑**）/ `NotTrusted`（签名者不受信）。

判定三档：

- 🟢 **可解释**：路径在 `C:\Windows\`、`C:\Program Files\` 下，签名 `Valid`，签名者是知名厂商或 `Microsoft Windows`。列出来，标注「可解释」，不劝退。
- 🟡 **需人工确认**：无签名但路径正常、单一文件、用户能说出它是干什么的（冷门工具、便携软件、公司内部工具、编译器工具链）。写「需用户确认是否为本人安装」。
- 🔴 **高度可疑**：`NotSigned`/`HashMismatch` **且** 至少满足两条——路径在 `%APPDATA%`/`%TEMP%`/`C:\ProgramData\` 随机名目录、可执行文件名随机（8 位以上字母数字混排）、任务计划名为 `Update`/`SystemService` 类伪装名且作者为空、命令行带 URL 或 `-k`/`/silent` 之类静默参数。

不要按名字判罪：`svchost.exe`、`RuntimeBroker.exe` 在用户目录里是伪装的 🔴；`update.exe` 在 `C:\Program Files\WindowsApps\` 里可能完全正常。

### 3. 浏览器入口与快捷方式（只读解析，不写回）

快捷方式劫持的典型形态：`.lnk` 目标还是浏览器，但 `Arguments` 尾部多了一串推广地址；或者目标被换成一个「启动器」。本段不调用 `Save()`、不回写文件；`WScript.Shell` / `CreateShortcut` 的 COM 运行时副作用与 `.lnk` 解析边界仍为 `[待核实]`。原始路径与参数只在内存中用于判断，默认仅显示类别、特征和截断后的标签：

```powershell
$sh = New-Object -ComObject WScript.Shell
$roots = @("$env:USERPROFILE\Desktop", "$env:PUBLIC\Desktop",
           "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
           "$env:ProgramData\Microsoft\Windows\Start Menu\Programs")
$roots | Where-Object { Test-Path $_ } | ForEach-Object {
  Get-ChildItem $_ -Filter *.lnk -Recurse -ErrorAction Continue | Select-Object -First 400
} | ForEach-Object {
  $l = $sh.CreateShortcut($_.FullName)
  $suspect = ($l.Arguments -match 'https?://|utm_|\.htm|\.cn/|\.com/') -or
             ($l.TargetPath -notmatch '(?i)\\(chrome|msedge|firefox|iexplore|360se|QQBrowser)\.exe$' -and
              $l.TargetPath -match '(?i)\.exe$')
  if ($suspect) {
    [pscustomobject]@{
      Lnk = (Limit-AdwareLabel $_.Name 80)
      LnkKind = (Get-AdwarePathKind $_.FullName)
      TargetKind = (Get-AdwarePathKind $l.TargetPath)
      TargetLeaf = (Get-AdwareLeaf $l.TargetPath)
      ArgsFlags = (Get-AdwareFlags $l.Arguments)
      IconKind = (Get-AdwarePathKind $l.IconLocation)
      WorkDirKind = (Get-AdwarePathKind $l.WorkingDirectory)
    }
  }
} | Select-Object -First 40 | Format-List
```

红线特征（满足即列为疑点，仍要用户确认）：

- `Args` 里出现 `http://` / `https://` / `?utm` / 导航站域名，尤其**浏览器 exe 后面挂着网址**——这就是主页劫持最常见的写法。
- `Target` 指向 `%LOCALAPPDATA%`、`%TEMP%`、`C:\ProgramData\` 下的 exe，而不是真正的浏览器路径。
- `Icon` 指向用户目录（图标被换成「浏览器样子」以骗点击）。
- 同一浏览器在桌面/任务栏/开始菜单三个位置的 `Args` 不一致（只改了一个，说明是后加的）。

浏览器侧只读核查（读注册表与配置文件，不改）：

```powershell
# 默认浏览器与协议关联（Hash 只显示是否存在与长度，不显示原值）
$uc = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice' -ErrorAction Continue
[pscustomobject]@{
  AssocProgId = (Limit-AdwareLabel $uc.ProgId 60)
  AssocHashPresent = if ($uc.Hash) { '是（长度 ' + $uc.Hash.Length + '）' } else { '否' }
}
# 浏览器主页设置（以 IE 旧路径为例；Chrome 读 Preferences JSON）
$ie = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Internet Explorer\Main' -ErrorAction Continue
[pscustomobject]@{
  StartPageFlags = (Get-AdwareFlags $ie.'Start Page')
  SearchPageFlags = (Get-AdwareFlags $ie.'Search Page')
  DefaultPageFlags = (Get-AdwareFlags $ie.'Default_Page_URL')
}
$p = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Preferences"
if (Test-Path $p) {
  $j = Get-Content $p -Raw -Encoding UTF8 | ConvertFrom-Json
  [pscustomobject]@{
    HomepageFlags = (Get-AdwareFlags $j.homepage)
    HomepageIsNewTab = $j.homepage_is_newtabpage
    StartupUrlFlags = (($j.session.startup_urls | ForEach-Object { Get-AdwareFlags $_ }) -join ' | ')
    StartupUrlCount = @($j.session.startup_urls).Count
    RestoreOnStartup = $j.session.restore_on_startup
  }
}
```

读到可疑 URL 只在内存中比对，展示与报告中只保留脱敏后的特征；不删除、不回写。改主页属于 L2，必须等人工授权。

### 4. 当前源码中的截断与盲区（预算总表见第 4 节）

| 项目 | 当前源码事实 | 状态 |
|---|---|---|
| 时间窗 | 安装清单 60 天、MsiInstaller 事件 30 天、目录 30 天 | 查询过滤已实现 |
| 结果记录 | 安装 60、事件 40、Program Files 两固定根合并后 30、用户目录两固定根合并后 30、任务 60、服务 60、快捷方式命中 40 | 各查询/展示处已实现 |
| Startup 候选 | 只有注释写“上限 80”，没有计数或截断语句 | 声明值，未实现硬上限 |
| 签名核验候选 | 只有注释写“上限 40”，没有计数或截断语句 | 声明值，未实现硬上限 |
| 快捷方式候选 | `Get-ChildItem ... -Recurse | Select-Object -First 400` 位于每根目录循环内 | 已实现每根目录上限，不是全局 400 条 |
| 全局结果预算 | “合计 ≤300”仅为规划建议 | 未实现 |
| 执行工作量 | 无命令超时、总执行时间或递归深度控制；重解析点行为未核实 | 待实现 / 待核实 |

必须写进报告的盲区：

- 非管理员会话读不到的注册表分支（`HKLM` 部分键）、`Get-BitLockerVolume` 之类需提权的调用。
- 用户级之外的安装（另一账户装的）、已经卸载但服务残留的、UWP/MSIX 包内的推广组件（本技能未提供专门的包读取或判定命令，未覆盖）。
- 驱动级/内核态推广（有 `*.sys` 常驻）——本技能不分析内核驱动，转 `Windows排障.skill` 或 `蓝屏定因.skill`。
- 完整进程列表和进程树（本技能未提供，交接给相邻技能）；浏览器扩展目录枚举（本技能未提供 Chrome/Edge 扩展目录读取命令，名称、ID 和是否劫持均未覆盖）。
- 递归目录遍历可能遇到的重解析点、权限失败和无深度限制；未实现命令超时和总执行时间上限。

## 二、处置：定级 + 三道闸门

侦察结束后，把「建议动作」按影响分级，逐条给影响与回滚。**定级只针对写入动作，L0 侦察不在表内**。

| 级别 | 含义 | 本技能典型动作 | 回滚 |
|---|---|---|---|
| **L1 可逆** | 不删数据、可一键恢复 | 结束托盘进程、禁用（非删除）可疑自启项、`Disable-ScheduledTask`、停止非系统服务 | 重新启用任务/服务；进程重启即回 |
| **L2 需确认** | 改变软件存在状态 | 走官方卸载器卸载、`Remove-AppxPackage` 卸 UWP 推广包、把被改的主页/搜索引擎改回 | 重装该软件；主页改回原值（先记录原值） |
| **L3 高风险** | 删文件或注册表键 | 删残留目录、删 `Run` 注册表值、修复 `.lnk` 目标与参数、清浏览器配置里的推广项 | 先导出 `.reg` 备份 + 目录改名而非直删 |
| **L4 锁死** | 动系统完整性 | `takeown`/`icacls` 强改系统目录 ACL 后删除、改 `Winlogon`/`Shell` 等系统键、动组策略/`bcdedit`、删 `System32` 下任何文件 | 无通用回滚，必须系统还原点或重装 |

三道闸门（一个字都不许省）：

1. **核对校验**：把「要动的对象」逐条列出来——完整路径、注册表全键名、任务全名、要改成的值、当前值、影响范围、回滚方式。列不全就不许往下走。
2. **危险操作确认**：明确指出这条动作可能带来什么（软件打不开、开机项丢失、浏览器配置被重置、需要重登账户），并给出「不动它也行」的替代观察方案。
3. **人工最后授权**：等用户明确回答「执行 / 确认 / 做吧」。用户说「你看着办」不算授权；用户只授权了 A 项，不许顺手做 B 项。

**卸载优先级**（能低级别解决就不上高级别）：

1. 程序自带的卸载器（`UninstallString` 那条命令，原样执行，别自己拼参数）；
2. 系统「设置 → 应用 → 已安装的应用」；
3. `Get-AppxPackage <名> | Remove-AppxPackage`（仅 UWP/MSIX）；
4. 第三方卸载工具（最后手段，且它自己常是推广渠道，用前先看签名）。

**先备份再删**：任何 L3 动作前，把要删的注册表键导出（`reg export "键路径" "D:\backup\xxx.reg" /y`），把要删的目录改名成 `xxx.bak` 观察三天，确认无副作用再删。

## 三、误判表（这些「可疑」通常不是流氓软件）

| 现象 | 常见真相 |
|---|---|
| 托盘里厂商工具常驻（如主板/显卡/笔记本控制中心） | 驱动配套组件，签名有效，属 🟢，只需告知 |
| 杀毒/输入法/网盘自带更新器 | 正规软件的更新机制，签名有效 |
| 公司 IT 推送的软件、无签名的内部工具 | 组织统一部署，🟡，让用户问 IT |
| 用户自己装的冷门/开源工具（无数字签名） | 🟡，签名缺失不等于恶意 |
| 绿色免安装软件（无卸载项、无安装日期） | 清单里查不到属正常，靠目录与自启佐证 |
| Windows 自带组件（`Get Help`、`Phone Link`、OEM 预装） | 系统/OEM 预装，仅告知，不劝删 |
| 驱动附带的控制面板与遥测服务 | 属驱动，勿按推广处理 |
| 测试签名驱动/开发者模式组件 | 开发环境产物，🟡 |
| 浏览器扩展带来的新标签页 | 扩展行为，处理入口在扩展页而非系统 |
| 计划任务里名字叫 `Update` 的任务 | 大厂常用名，先验签再判 |

## 四、L0 操作性质、三维度预算与超时语义

本技能把「不改系统状态」与「没有任何运行时副作用」分开判断。以下结论以源码和本轮静态核查为限；本轮未运行这些命令，凡源码不能证明的运行时行为都标 `[待核实]`。任何写入、终止进程、禁用任务/服务、删除文件或注册表键、卸载、隔离、修复和配置修改均不属于 L0，只能按第二节分级并走三道闸门。

### 4.1 操作性质核对表

| 操作（源码位置） | 源码可确认的性质 | L0 边界与未验证点 |
|---|---|---|
| 注册表读取：`Get-ItemProperty`（Uninstall、IE `Main`、`UserChoice`） | 读取型注册表查询；能否读取取决于键和当前身份权限 | L0；不写入；读取失败不得当作没有项 |
| Windows 事件日志：`Get-WinEvent`（MsiInstaller 11707/11724） | 读取 Application 日志中的指定事件 | L0；依赖事件日志服务和读取权限；未检查到不等于事件不存在 |
| 文件和目录元数据：`Get-ChildItem` | 读取目录/文件元数据；快捷方式段含 `-Recurse` | L0；不读普通文件内容；无递归深度、命令超时和显式重解析点控制 |
| CIM/WMI：`Get-CimInstance`（Win32_StartupCommand、Win32_Service） | 读取 CIM/WMI 对象；依赖 provider、服务和权限 | L0；不调用 WMI/CIM 方法改写对象；查询开销与超时行为 `[待核实]` |
| 计划任务：`Get-ScheduledTask` | 读取任务、触发器、Action 等定义 | L0；不注册、不禁用、不删除任务；服务不可用时记录实际状态 |
| 服务：`Get-CimInstance Win32_Service` | 读取服务状态、启动类型、账户和路径 | L0；不启动、停止、更改或删除服务 |
| 签名：`Get-AuthenticodeSignature` | 读取指定文件的签名与验证状态，不执行被检文件 | L0；证书链、吊销或联网检查的行为 `[待核实]`；不导入证书、不改信任设置 |
| 快捷方式读取：`New-Object -ComObject WScript.Shell`、`CreateShortcut()` | 源码读取 `.lnk` 的属性；代码中没有 `.Save()` | COM/`.lnk` 解析的运行时副作用 `[待核实]`；不得写回或保存快捷方式 |
| 浏览器配置读取：IE `Main`/`UserChoice`、Chrome `Default/Preferences` | 读取协议关联、主页设置和指定 JSON 字段 | L0；属于隐私数据，必须先按第六节脱敏；不读取 Cookie、历史记录、密码或扩展数据 |
| 进程清单/进程树 | 源码没有 `Get-Process`、`Win32_Process` 或其他完整进程采集链 | 本技能不提供该能力；需要时按第九节做文本交接，不擅自增加采集 |
| 报告文件写入 | 本技能不提供自动写报告的命令或路径 | 默认只展示；用户自行决定是否保存，详见第七节 |

### 4.2 结果记录预算（进入展示或报告的内容）

「结果记录预算」约束最终进入结果集或报告展示的记录数。源码中现存的局部上限如下；它们按各自查询或展示段分别计算，不能相加后宣称已有“全局上限”：

| 检查项 | 源码位置与截断方式 | 计数对象 | 状态 |
|---|---|---|---|
| 近期安装清单 | Uninstall 查询后排序并 `Select-Object -First 60` | 进入该清单展示的软件条目 | 已实现（该清单上限 60） |
| MsiInstaller 事件 | `Get-WinEvent` 使用 `-MaxEvents 40` | 返回并进入展示的指定事件 | 已实现（事件查询上限 40） |
| Program Files 新增目录 | 合并 `C:\Program Files` 与 `C:\Program Files (x86)` 的结果后过滤、排序，再 `Select-Object -First 30` | 两个固定根合并进入展示的目录条目 | 已实现（两固定根合并后最多 30 条） |
| 用户目录新增目录 | 合并 `$env:LOCALAPPDATA` 与 `$env:APPDATA` 的结果后过滤、排序，再 `Select-Object -First 30` | 两个固定根合并进入展示的目录条目 | 已实现（两固定根合并后最多 30 条） |
| Temp 安装包残骸 | 过滤、排序后 `Select-Object -First 30` | 进入展示的临时文件条目 | 已实现（该查询上限 30） |
| 第三方计划任务 | 排除系统任务后 `Select-Object -First 60` | 进入展示的任务条目 | 已实现（该清单上限 60） |
| 非 Windows 路径服务 | 过滤后 `Select-Object -First 60` | 进入展示的服务条目 | 已实现（该清单上限 60） |
| 快捷方式疑点 | 过滤后 `Select-Object -First 40` | 进入快捷方式疑点展示的 `.lnk` | 已实现（疑点清单上限 40） |
| 全局合计 ≤300 | 现无任何汇总计数、合并截断或超限记录机制 | 无 | **规划建议，未实现；不得当作硬上限** |

本技能未新增全局硬上限。现有局部上限只截断输出，未统计或记录截断前候选总数；达到上限时只能记录“已截断，未处理数量未知/未记录”，不得宣称完整覆盖。若后续要新增硬上限，必须同时写明计数对象、截断位置、超限记录和未处理范围，并另行验证；不能以注释或本表代替实现。

### 4.3 子项采集预算（进入进一步处理的候选对象）

子项采集预算约束进入后续处理（例如签名核验、快捷方式解析）的候选对象数，不等同于上面的结果记录数：

| 子项 | 源码现状 | 计数对象与截断位置 | 状态 |
|---|---|---|---|
| Startup 候选 | 注释写作「上限 80」，但查询结果没有计数、截断或停止语句 | 未定义实际计数对象；无截断位置 | **声明值，未实现硬上限**；不得称为已实现 80 条 |
| 签名核验 | 注释写作「上限 40」，但 `$exe` 中所有通过 `Test-Path` 的项都会进入验签流程 | 未定义实际计数对象；无截断位置 | **声明值，未实现硬上限**；不得称为已实现 40 条 |
| 快捷方式 `.lnk` | 每个根目录执行 `Get-ChildItem ... -Recurse` 后，在进入 `CreateShortcut` 解析前执行 `Select-Object -First 400` | 每个根目录送入后续解析的 `.lnk` 候选项 | **已实现每根目录候选项上限 400**；不是全局 400 条；`Get-ChildItem -Recurse` 的遍历本身仍无深度/总量上限 |

本技能没有把上述子项上限与结果预算强行取最小值；只有计数对象相同的上限才可直接比较，不能把不同对象混成一笔账。

### 4.4 执行工作量预算与超时语义

- **已实现的范围过滤**：Uninstall 安装日期为近 60 天，MsiInstaller 事件为近 30 天，目录创建时间为近 30 天。这些是时间窗筛选，不是执行时间保证。
- **未实现的工作量限制**：没有命令级超时、总执行时间、递归深度、全局文件/目录数量、重解析点跳过或并发控制；快捷方式 `-Recurse` 的遍历开销和权限失败面未受此技能控制。
- **停止等待**：调用方不再等待，不代表底层命令、系统服务或事件查询已停止。本技能源码没有停止等待、后台等待或取消包装；不得把它写成已有超时保护。
- **命令自身超时**：只有命令或 API 自身提供、且源码实际使用超时参数时才算已实现。当前源码没有显式超时参数；个别 cmdlet 或系统服务的内部行为 `[待核实]`，不能据此宣称已有命令级超时。
- **外部进程强制终止**：会改变进程或系统状态，不在 L0 边界内。本技能不引入 `Stop-Process`、任务终止、服务停止或其他系统状态修改操作来制造“超时”。
- **超时或中断后的记录**：只保留已取得的部分证据，逐项记录未完成范围、失败原因、实际数量、上限/截断和覆盖完整性；主状态使用 `超时或部分完成`，不得写成正常或完整覆盖。若无法在现有技能内安全、准确表达命令级超时，应保留为 `[待实现]`/`[待核实]`，不得虚构时间保证。
- 对象数量上限不是执行时间保证；时间窗也不是覆盖完整性保证。任何截断都必须注明“未处理”的范围。

## 五、检查记录与状态聚合

本技能每次侦察都应为实际发起的检查项建立检查记录；没有发起的项目在范围或盲区中列出，不得伪造检查结果。检查记录至少包含以下字段：

| 字段 | 记录要求 |
|---|---|
| 检查项 | 对应哪个侦察步骤或检查对象 |
| 检查结果 | 已观察到的简短事实；不替代主状态 |
| 主状态 | 只能取治理规范规定的八状态之一：`正常`、`异常`、`不确定`、`未检查`、`无权限`、`不适用`、`工具缺失`、`超时或部分完成` |
| 原因标签 | 可多个，如 `权限不足`、`工具缺失`、`超时`、`部分完成`、`已发现异常`；原因标签不是额外主状态 |
| 错误信息 | 真实错误或失败摘要；不得写入密码、令牌、原始命令参数等敏感内容 |
| 证据来源 | 检查项、命令或数据源、路径类别；原始敏感值不得进入默认记录 |
| 检查时间 | 实际检查时间（至少到分钟；跨时区场景标明时区） |
| 实际检查数量 | 实际读取/检查的候选或记录数 |
| 上限与截断情况 | 使用了哪个上限、是否达到、截断了哪些对象、是否保留未处理计数 |
| 是否完成约定覆盖 | `是` 或 `否`；为 `否` 时说明缺口。该字段不是主状态 |

三种口径必须分开使用，不得互相替代：

| 口径 | 用途 | 禁止 |
|---|---|---|
| 🟢 / 🟡 / 🔴 三档线索 | 仅对可疑性作线索分级 | 不得当作八状态或动作等级 |
| 八状态 | 每个检查项的唯一主状态及聚合 | 不得用于判断处置动作等级 |
| `L1–L4` 动作风险 | 仅约束处置动作分级和授权 | 不得用于标注检查结果为正常/异常 |

记录与聚合规则：

- **无输出 ≠ 正常**：命令无输出、JSON 字段缺失或 `Test-Path` 为假，只能按实际原因记 `未检查`、`不适用`、`不确定` 或对应阻断状态，不能直接写成正常。
- **权限不足 ≠ 未发现异常**：`HKLM`、任务计划、服务等读取失败应记录 `无权限`（或实际工具/服务阻断状态）和原因标签，不写成「未见异常」。
- **部分完成 ≠ 完整检查**：已取得局部输出但中途失败、超时或中断时，记 `超时或部分完成`，同时保留已取得的局部证据、未完成范围与覆盖缺口。
- **异常与超时/部分完成并存**：按项目负责人已验收的治理规范 §7.4 记录：主状态为 `超时或部分完成`，原因标签保留 `已发现异常`，发现事实独立保留并计数；不得因主状态是阻断或部分完成而删除异常事实。如负责人另行更新该优先级，以最新书面裁决为准，本技能不自行补定。
- **聚合**：仅在全部适用子项完整执行且全部为正常时，才能把组或整体汇总为 `正常`。任何未完成的适用子项都不得汇总为正常；证据不足用 `不确定`，未发起检查用 `未检查`，权限/工具阻断用对应状态。
- **“未验证”是验证覆盖标记**，不是第九种主状态，不是失败，也不进入八状态计数。
- 不把 `不适用`、`无权限`、`工具缺失`、`未检查`、`超时或部分完成` 或 `不确定` 计入或折算为正常。组主状态按整体完成情况和实际阻断原因聚合，同时保留所有已确认异常事实。

## 六、字段级隐私脱敏与展示规则

**执行时机**：在把任何原始数据组成表格、摘要或报告文本之前完成脱敏。默认展示、检查记录、九节报告和用户自行保存的版本都只使用脱敏后的值。原始字符串只可在内存中用于匹配和分类；不得用「用户自行保存」或「默认不写文件」作为跳过展示前脱敏的理由。不得为了验证脱敏读取真实浏览器数据、用户个人目录或其他隐私数据。

| 数据类别 | 允许保留 | 必须掩码、去标识化或默认不输出 |
|---|---|---|
| 用户目录和安装路径 | 路径类别（用户目录、Program Files、ProgramData、Temp、UNC 等）、必要时的末级名称 | 用户名、完整用户目录、完整安装位置、临时目录全路径、UNC 共享路径 |
| 卸载命令及参数 | 入口类型（`rundll32`、MSI、厂商卸载器、脚本）、静默参数、URL/UNC 特征、长度 | 原始 `UninstallString`、命令行原文、原始 URL、参数值 |
| 服务账户和服务路径 | 账户类别（LocalSystem、LocalService、NetworkService、域/本地账户、虚拟服务账户）、路径类别和特征 | 域/本地用户名、服务原始 `PathName`、完整命令行和参数 |
| 计划任务动作 | 任务名称/路径的截断标签、Action 可执行文件类别、参数特征、作者是否存在 | 完整任务路径中的用户标识、原始 Action、原始参数、作者原文 |
| 快捷方式参数 | 含 URL/静默参数/脚本入口等特征、长度、目标类别、末级目标名称 | `.lnk` 完整路径、原始 `Args`、完整目标/工作目录、图标完整路径 |
| IE 注册表关联信息和 Hash | `ProgId` 脱敏标签，Hash 是否存在及长度 | 原始 Hash 值、原始注册表路径中的用户标识、关联命令行原文 |
| Chrome 主页/启动页/恢复会话信息 | URL 存在性和特征、启动 URL 数量、`restore_on_startup` 数值 | 原始主页 URL、启动 URL、查询串、书签/历史/Cookie/密码/扩展数据 |
| 其他 | 证据来源的命令类别、时间、路径类别、检查数量和截断标记 | 邮箱、令牌、密钥、凭据、原始文件路径、原始过滤命中的敏感字符串 |

显示规则：

- 使用第 0 节的 `Limit-AdwareLabel`、`Get-AdwarePathKind`、`Get-AdwareFlags`、`Get-AdwareLeaf`、`Get-AdwareSignerLabel`、`Get-AdwareAccountKind` 作为最低脱敏边界；未列入的值默认不展示。标签长度使用各函数/调用给出的上限（80/64/60/40 等），超过时显示 `…[截断]`，不得将截断后的内容宣称为完整原文。
- 签名者默认只显示主题中显式 `O=` 的脱敏组织标签；不得显示 `CN` 原文（`CN` 可能包含自然人姓名，长度截断不能代替脱敏）。缺少可展示的 `O=` 组织标识时显示“证书主题已隐藏”，不上传、不显示完整证书。
- 默认不输出字段：邮箱、用户名、完整用户路径、URL 全值、原始命令和参数、原始注册表值、原始哈希、浏览器历史/Cookie/密码、扩展数据、对诊断无必要的其他个人数据。
- 展示前脱敏优先于输出格式化；不得先 `Format-List`/`Out-File` 原始对象再要求用户删除敏感字段。用户自行保存报告时，同样不得在保存版本中恢复原始敏感字段。
- 用户在 L1–L4 授权核对中确需识别具体对象时，按第二节闸门最小必要展示，不写入默认侦察报告或通用输出；不得因此扩大到邮箱、密码、浏览器资料等无关隐私。
- 记录数量与截断仍按第 4 节执行；脱敏标签不得把被截断的原始值或更多隐私拼回可见文本。

## 七、报告内容结构与交付（方案 C：默认不自动落盘）

本技能默认只采集、整理并展示脱敏后的结果，**不自动创建、写入、覆盖报告文件**，也不使用临时报告、默认目录报告、后台写入或任何其他隐式文件写入。用户需要留存时，自行决定保存位置与保存方式；建议文件名为 `adware_audit-<标签>-<YYYY-MM-DD>.md`（标签由用户自选且不得包含身份信息），但本技能不自动创建该文件。用户自行保存时使用的是第 6 节处理后的内容，不得要求用户自行识别和删除敏感字段。

报告采用以下九节内容结构（这是内容模板，不是自动写入动作）：

1. 一句话结论（广告来自哪里、几个程序、装于何时）
2. 环境与侦察范围（主机标识、时间、权限状态、上限/截断、实际覆盖范围）
3. 近期安装清单（时间 / 名称 / 发布者 / 签名 / 卸载入口类型与参数特征 / 判定；原始路径与命令行已脱敏）
4. 自启与服务清单（类型 / 标签 / 路径类别与特征 / 签名状态 / 账户或动作特征 / 判定；原始路径、账户和参数不展示）
5. 快捷方式与浏览器入口（`.lnk` 标签 / 目标类别与末级标签 / 参数特征 / 图标类别 / URL 特征 / 疑点；原始路径、URL 和 Hash 不展示）
6. 可疑项汇总（按 🔴/🟡 分组，每项一句「为什么可疑」+「需要用户确认什么」）
7. 建议处置（表：动作 / 级别 / 影响 / 回滚 / 是否已授权）
8. 盲区（逐条写没测到什么、为什么）
9. 脱敏后的关键输出摘要（截断到关键行，标注命令、检查时间与脱敏方式；不包含原始敏感值）

以上九节均为第 6 节处理后的内容。报告不自动落盘；用户自行保存时按本节结构组织内容。

## 八、进阶工具操作白名单（仅明确请求后使用）

Autoruns、Process Explorer、Sigcheck 不属于第 1 节的 L0 自动命令链；本技能不自动下载、启动或联网。只有用户或项目负责人明确要求并确认范围后，才可作为辅助查看。它们是独立工具，工具版本与运行时行为未在本轮验证；以下未确认项标 `[待核实]`。复制、转述或展示其任何输出前，仍须执行第 6 节脱敏，不得把原始窗口内容、日志或截图中的敏感值写入报告。

### 8.1 Autoruns（微软官方 Sysinternals）

- **允许查看**：启动项、计划任务、服务、驱动等自动运行条目的列表、签名状态和配置摘要（具体页面与版本以本机为准 `[待核实]`）。
- **禁止修改**：不得勾选或取消勾选以禁用条目，不得删除、修复、保存或导入配置，不得执行任何可能写入注册表、计划任务或服务配置的操作。
- **联网与 VirusTotal**：VirusTotal 列、在线查询和自动提交行为取决于版本与设置 `[待核实]`；不得启用在线查询、上传或 VirusTotal 提交。无法确认已关闭时，停止使用。
- **范围、递归与预算**：本技能不自动运行 Autoruns，未实现其条数、时间或文件递归的硬预算；只由用户明确限定查看范围与时长，不对全盘或未授权目录做批量操作。

### 8.2 Process Explorer

- **允许查看**：进程树、选中进程的属性、签名和由用户明确选中的进程详情；如显示路径或命令行，须先按第 6 节处理。
- **禁止修改**：不得结束、挂起或恢复进程，不得设置优先级、调试、注入、替换或删除进程对象，不得修改服务或启动项，不得以本技能名义自动提权。
- **联网与 VirusTotal**：VirusTotal 集成、在线查询或自动上传行为 `[待核实]`；不得启用在线查询或提交，无法确认时停止使用。
- **范围、递归与预算**：没有文件递归扫描；只查看用户明确选中的进程与范围。本技能没有自动采集、数量或时间硬预算，不扫描无关用户数据。

### 8.3 Sigcheck

- **允许查看**：对用户明确指定的单个文件或窄范围目录查看签名、版本等信息。原示例 `sigcheck -q -e -s <目录>` 只是用法参考，不是本技能自动执行的命令；各参数含义、递归语义和版本兼容性以本机帮助为准 `[待核实]`。
- **禁止修改**：不得执行被检文件，不得修改文件、信任设置或隔离状态，不得下载或安装工具，不得扫描未授权路径。
- **联网与 VirusTotal**：任何在线查询、VirusTotal 提交或上传选项（若该版本提供）`[待核实]`；不得使用，也不得启用自动上传。
- **递归、范围与预算**：示例含 `-s`，但在使用前必须核实其递归范围和本机版本行为；不得对整盘、用户个人目录或浏览器数据目录递归。范围、数量和时长以用户确认的窄目录为限；本技能未实现自动计数或超时硬上限。

### 8.4 通用限制

- 只使用已存在、来源可信的官方工具；不引入任何第三方「一键清理」「注册表清理」工具，不下载或安装软件。
- 工具界面、日志与截图可能显示原始路径、账户、URL 或其他隐私；本技能不把它们作为默认 L0 输出，引用前必须按第 6 节处理。
- 三者的只读查看不等于已证明绝对无副作用；内存、联网、缓存、证书链或 VirusTotal 行为未核实之处均标 `[待核实]`。

## 九、运行边界、权限前提与文本交接

### 9.1 权限与失败记录

- 源码没有管理员身份检测，也不自动提权；是否以管理员身份运行由用户自行决定并承担后果。非管理员身份下，`HKLM` 读取、任务计划和服务查询等可能失败。
- 读取失败按第 5 节记录：权限不足记 `无权限` 和原因标签；服务或组件不可用记实际阻断状态，不得记成「未发现异常」或「正常」。仍有权限执行的用户范围检查不能因此被跳过，除非用户要求停止。
- 本技能不停止服务、不结束进程、不改策略、不改注册表、不启用/禁用任务，不自动安装或运行外部工具。

### 9.2 Windows 与 PowerShell 前提

- 本技能面向 Windows 本机，依赖 PowerShell 的 CIM/WMI、计划任务和注册表相关命令；非 Windows 环境不适用。
- 源码未检测具体的 Windows 版本或 PowerShell 版本，本轮也未做动态验证；Windows 10/11、Windows Server、PowerShell 5.1/7 的命令可用性 `[待核实]`。执行前应确认所需模块/工具存在；缺失时按 `工具缺失` 或 `不适用` 如实记录，不虚构结果。
- 特定命令的权限、服务依赖、执行开销和超时行为以实际环境为准；未知项保留 `[待核实]`。

### 9.3 浏览器覆盖边界

- 本技能只读取 IE 的 `Main`/`UserChoice` 注册表项，以及 Chrome `Default\Preferences`；不读取 Cookie、历史、密码或扩展数据。
- **未覆盖**：Microsoft Edge、Firefox、其他 Chromium 浏览器、Chrome 的非 `Default` profile、浏览器扩展目录与扩展数据。本技能没有扩展目录枚举命令；不要在报告中暗示已检查这些内容。
- Chrome `Default\Preferences` 不存在或不可读时，应记录 `未检查`、`无权限` 或 `不适用`（取决于实际证据），不得写成「无毒」或「没有可疑入口」。浏览器不可用或用户不允许读取时同样记录覆盖缺口。

### 9.4 进程与文本交接

- 本技能不提供完整进程枚举、进程树采集或进程行为监控；需要进程信息时使用相邻技能，不将本技能描述成已具备进程排查能力。
- `Windows排障.skill` 对应 `ops-win-host-triage`；`蓝屏定因.skill` 对应 `ops-emulator-vmm-bsod`。这两项是文本交接与分工，不是已证实的程序化调用或运行时依赖，本技能不自动调用它们，也不修改这些技能。
- 被检软件的卸载命令和参数可能改变系统状态，只能按第二节的 `L1–L4` 分级和三道闸门处理，不能因为“只需卸载”而绕过 L2 确认、人工最后授权或适用的 L3 备份要求。
