# mac-tool-inventory

在本地盘点 macOS 应用、命令行工具和全局 npm 包，找出重复安装、失效链接，以及两次盘点之间的变化。独立的 `verify` 命令可以校验单个 Mach-O 文件。

需要 Python 3.11 或更新版本，无需安装第三方包。将两个 Python 源文件放在同一目录，在该目录运行命令。盘点只读，工具不会运行发现的软件、下载更新或替换文件。

## 试用

以下示例在临时目录创建一个虚构的 npm 包，并比较版本变化。

```sh
demo="$(mktemp -d)"
mkdir -p "$demo/node_modules/@sample/ink"
package="$demo/node_modules/@sample/ink/package.json"
printf '%s\n' '{"name":"@sample/ink","version":"1.0.0"}' > "$package"
python3 -B mac_tool_inventory.py scan --root "$demo" --json > "$demo/before.json"

printf '%s\n' '{"name":"@sample/ink","version":"1.1.0"}' > "$package"
python3 -B mac_tool_inventory.py scan --root "$demo" --previous "$demo/before.json"
```

输出中的 `changed (1) 'npm1/@sample/ink'` 表示同一位置的包发生了变化。

## 盘点自己的目录

按需替换示例目录。各选项可以单用或重复使用。只扫描指定目录的第一层，npm 额外读取一层 `@scope`，忽略隐藏项。

```sh
python3 -B mac_tool_inventory.py scan --apps ./apps --bin ./bin --bin ./tools --npm ./node_modules
```

| 选项 | 采集范围 | 重复判断 |
| --- | --- | --- |
| `--apps DIR` | `.app` 内的 `Contents/Info.plist`，支持 XML 和二进制 | Bundle ID，缺失时使用名称 |
| `--bin DIR` | 带执行位的普通文件，记录大小和修改时间 | 文件名 |
| `--npm DIR` | 全局 `node_modules` 内的 `package.json` | 包名，包含作用域 |
| `--root DIR` | 指定根目录下已有的 `Applications`、`bin` 和 `node_modules` | 与上面三种相同，不能和它们混用 |

加 `--json` 输出版本为 1 的快照，包含 `sources`、`items` 和 `duplicates`。加 `--previous FILE` 比较旧快照，列出 `added`、`removed` 和 `changed`。保存新快照时请使用另一个文件名，以免 shell 提前清空旧文件。

- 输出使用 `apps1`、`bin1` 等来源编号和相对位置，省去绝对路径。两次盘点需使用相同目录和顺序。来源编号无法识别同一编号换了目录。分享前请检查软件名称、文件名及版本。
- 对链接仅解析目标位置。目标越界时记录 `external-link`，不会读取外部包的清单。失效或循环链接标为 `broken-link`，指向目录内的作用域链接标为 `skipped-scope-link`。只将状态为 `ok` 的条目纳入重复判断。
- 单个元数据文件上限为 4 MiB，损坏、缺失或超限时标为 `invalid-metadata`。旧快照上限为 32 MiB。命令文件只比较元数据，同大小和修改时间的内容替换可能无法发现。

## 离线校验

仅限 macOS。需要本地可用的 `/usr/bin/lipo` 和系统 Security 框架。请从可信的独立发布渠道取得 SHA-256 和 Team ID，替换下面的占位值。

```sh
python3 -B mac_tool_inventory.py verify ./candidate \
  --sha256 "$EXPECTED_SHA256" --arch arm64 --team-id "$EXPECTED_TEAM_ID" --json
```

- 只接受普通文件，拒绝链接和应用目录。工具在私有临时目录创建一份文件副本，流式计算摘要，退出时清理副本。请预留至少一份文件大小的本地空间。
- 每个 `--arch` 指定一个必须存在的架构，可重复传入。系统静态验证检查所有架构，要求 Apple 签发的 Developer ID Application 证书、有效证书链和匹配的十位 Team ID。缺少依赖、文件变化或任一检查失败都会拒绝通过。
- 校验明确禁用签名检查的网络访问，无法确认最新吊销记录和在线公证状态。结果只针对本次检查的文件内容。请在受控的本地目录操作，避免并发修改。

## 测试与退出码

运行 `python3 -B -m unittest -v`。测试使用临时样例，模拟系统签名与架构检查，覆盖成功、异常、缺少工具和超时。

退出码 `0` 表示完成盘点或校验通过。重复和损坏条目在盘点结果里标注。退出码 `1` 表示目录或快照错误、校验失败，`2` 表示参数错误。正常结果写到标准输出，错误写到标准错误。

## 许可

MIT
