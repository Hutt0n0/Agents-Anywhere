# 全量回归测试报告（2026-12-15）

> 测试对象：工作区 **210 个未提交改动** = ①移除所有内置官方域名（20 个目录）②Claude Code `entrypoint` 修复
> 方式：7 个独立测试代理并行 + 主代理独立核查。**未新增功能代码**；仅修复测试过程中发现的 2 个回归缺陷。

## 一、总体结论

| 子系统 | 结果 | 关键数字 |
| --- | --- | --- |
| connector-v3 | ✅ 通过 | 213 tests / 210 pass / 0 fail / 3 skipped（2 次整跑一致） |
| web-v3 | ✅ 通过 | 99 files / **803 tests 全通过**；typecheck ✅；7 clients up to date |
| server-v3 | ✅ 通过 | **105 passed**；ruff ✅；contracts `--check` ✅ |
| desktop-v3 | ✅ 通过 | 106 tests / 104 pass / 2 fail（**均为既有环境问题**）；typecheck ✅ |
| orches-cli | ✅ 通过 | vet / test / test -race / build 全绿（go 1.24.0） |
| dsh-bridge-next | ✅ 通过（修复后） | **267 tests / 265 pass / 0 fail**；`yarn check` exit 0 |
| v2 server | ⚠️ 代码通过 / 环境失败 | 1206 passed + **4 fail + 2 error（全部为 DB 权限）**；superuser 下 **1210 passed / 0 failed** |
| v2 connector | ✅ 通过 | **1720 passed / 0 failed** |
| v2 web-next | ⚠️ 通过（1 既有失败） | 577 tests / 576 pass / 1 fail（**HEAD 同样失败**）；typecheck ✅ |
| v2 desktop-workbench | ✅ 通过 | test:main **187/187**；renderer:typecheck ✅ |
| **端到端（真实浏览器）** | ✅ **通过** | entrypoint 修复在真实产品路径生效，含阴性对照 |

## 二、发现并修复的 2 个真实回归

两者都是「移除官方域名」改动未同步的连带影响，**不是新功能**。

### 2.1 `dsh-bridge-next` 构建校验断言过期（会让 CI 红灯）

- 现象：`corepack yarn check:build` 失败，`AssertionError: 7 !== 8`
- 位置：`dsh-bridge-next/scripts/check-client.ts:622`
- 根因：该改动删除了 `homeLinks` 里的「下载 Agents Anywhere 桌面端」外链（3 项 → 2 项），按钮数 8 → 7；同一改动更新了 `check-client.ts:425` 的按钮文案数组（9 → 8），**漏改了 622 行的数量断言**
- 影响：CI 的插件任务直接跑 `yarn check`，必红；`prepack` 同样失败
- 修复：`8` → `7`（1 行）
- 复验：`yarn check` exit 0，267 tests / 265 pass / 0 fail / 2 skipped

### 2.2 Desktop 云登录按钮在自托管场景必然报错（用户可见功能损坏）

- 现象：自托管（用环境变量或已保存服务器配置）时点「云登录」必抛 `invalidServer`
- 位置：`desktop-workbench/electron/main.ts:765`
- 根因：`resolveDesktopServer(input?.serverUrl ?? config.cloud.serverUrl)` —— `config.cloud.serverUrl` 现已改为 `""`（原为官方域名），`??` 不会在 `""` 上穿透，于是把 `""` 当作「用户显式传入的空地址」，而 `resolveDesktopServer` 对**显式空值**按设计抛 `invalidServer`
- 实证（真实函数 + 真实 config.json）：

| 调用 | 修复前 | 修复后 |
| --- | --- | --- |
| `resolveDesktopServer(undefined)` | 返回未配置 ✅ | 返回未配置 ✅ |
| `resolveDesktopServer("")`（main.ts 原样传入） | **THROW invalidServer** ❌ | — |
| 修法后 cloud 按钮（无 env） | — | 返回未配置 ✅ |
| 修法后 cloud 按钮（env 已配置） | — | 返回未配置，随后由 `activeDesktopServer()` 采纳 env origin ✅ |
| 表单输入真实地址 | ✅ | ✅ |
| 修法后 cloud 按钮（env 已配置） | — | 返回未配置，随后由 `activeDesktopServer()` 采纳 env origin ✅ |
| 表单输入真实地址 | ✅ | ✅ |

- 修复：`input?.serverUrl ?? (config.cloud.serverUrl?.trim() || undefined)`
- 复验：`desktop-workbench` test:main **187/187 pass**，无回归

## 三、端到端实战验证（最有说服力的一环）

真实部署 PG + Redis + router + server-v3 + web-v3 + connector + 真实 Claude Code，用**浏览器**操作：

1. `/sign-in` 渲染登录表单（非 Not Found），控制台 **0 错误**，工作台空状态正确，**无 "Connection was lost"**（证明 router CORS 配置正确）
2. UI 注册账号 → 设备 device-code 认领 → `online:true` → 工作台出现设备
3. 浏览器新建对话 → 真实模型回复 `E2E-REGRESS-OK` ✅
4. **落盘 `entrypoint` = `['agents-anywhere']`**（无 `sdk-ts`、无字段缺失）✅
5. **终端 `claude --resume` 列表显示该会话**（显示 prompt 原文）✅
   - **阴性对照**：把同一 transcript 复制成 `entrypoint=sdk-ts` + 独特 marker → **列表里完全不出现**，证明因果成立
6. 按 uuid resume：`claude -p --resume <uuid>` → 正确回答 `E2E-REGRESS-OK` / `E2E-PURE-CHECK` ✅
7. 隐私承诺：控制面 24 张表**无** message/timeline/turn 正文表（`assistant_conversations` 0 行）；connector `session_sidecar_items` **无 `content` 列**（只有 `summary_hash`）✅
8. 域名移除运行时验证：connector `login` 不带 `--server` → `invalid_usage` 明确报错；web 源码与构建产物（1887 个 `.next` 文件）中官方域名 **0 命中** ✅

## 四、既有的、非本次改动引起的问题（不阻塞）

| 问题 | 证据 | 结论 |
| --- | --- | --- |
| v2 server 4 fail + 2 error（`test_database_migrations.py`） | 需 `SET LOCAL session_replication_role`（仅 superuser 可设）；本机 `agents_anywhere` 的 `rolsuper=f`；换 superuser 后 **1210 passed / 0 failed** | 环境权限差异，非代码问题 |
| v2 web-next `file-preview-lifecycle` keyboard resize 失败 | 在 **pristine HEAD**（还原 12 个改动文件）上同样失败，连跑 4/4 稳定失败；根因是仓库不提交 lockfile，`react-resizable-panels` 解析到 4.27.3，断言针对旧 4.x 行为 | 依赖版本漂移，建议锁版本或更新断言 |
| desktop-v3 2 个失败 | 原生 `orches` Go 二进制未构建 / Go 工具链下载超时 | 环境缺依赖 |
| v2 server ruff 451 / connector ruff 111 | `server/` 与 HEAD 字节一致；改动文件 `connector/cli.py` 单独 ruff **0 错误** | 历史存量，CI 本就不跑 ruff |
| `dsh-bridge-next` 死 locale key `下载 Agents Anywhere 桌面端` | `src/client/locales.ts:142`，已无引用 | 无害，可后续清理 |
| `dsh-bridge-next` 孤儿 i18n key `viewOnGithub` | 无代码引用 | 同上 |

## 五、独立核查项（主代理执行）

| 检查 | 结果 |
| --- | --- |
| `bump-v3-version.mjs --check` | ✅ 版本一致 `3.0.0-beta.7`，androidVersionCode 300002007，iosBuild 7 |
| `sync-orches-skill.mjs check` | ✅ 生成物与源一致 |
| 全仓生产代码官方域名残留 | ✅ **0 命中**（TS/TSX/Python/Kotlin/Swift/Go/JSON/YAML/XML/Shell） |
| contracts JSON 合法性 | ✅ 192 文件 / 0 解析失败 / 34 个用 `aa.invalid` / 0 残留官方域名 |

## 六、覆盖边界（未验证）

- **iOS / Android**：无 Xcode（`xcode-select` 指向 CommandLineTools）、无 Android SDK，未构建。相关改动仅做静态检查。
- **Windows 专用测试**：connector-v3 中 3 项 skipped。
- **真实打包/签名/公证**：desktop-v3 的 electron-builder 产物、真实自动更新下载未验证。
- **真实公网第三方服务**：Tokens Anywhere 真实站点、Resend 真实邮件发送均为 mock。
- 未做多轮重复跑以排查偶发 flaky（多数关键套件跑了 2 次以上，结果一致）。

## 七、环境状态

- 测试期间启动的 router(8765) / server-v3(8080) / web-v3(3001) 均已停止，机器恢复测试前状态
- PG(55432) / Redis(56379) 保持运行（本轮开始前即存在）
- 所有一次性测试库已 DROP；未触碰开发库 `agents_anywhere`
- 日志保留在 `.local-dev/logs/`、`.local-dev/e2e-device/`（token 已脱敏）
- 工作区仍为 210 个未提交改动（我的 2 个修复落在**已改动文件**上，未新增文件）
