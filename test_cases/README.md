# Test Case 案例库

`test_cases/` 是仓库唯一的测试案例目录。这里集中保存全部自动化回归、案例模板和必须在
真实环境执行的验收案例；测试文件不得散落到其他源码目录，也不提供旧 `tests/` 别名，避免
同一个案例被 discovery 重复加载。

每个 TestCase 类只由其定义模块被 canonical discovery 收集一次（G1；DEV 2026-11-06 落地，依据 owner
原话「在3.1.0里面把所有性能优化方案落地」）。测试模块复用另一测试模块的 TestCase 夹具时，只能绑定模块
（`from test_cases import test_x as X`，在函数体内使用 `X.SomeTests`）或在函数内导入；不得在模块级
import、重命名、星号导入或赋值另一测试模块的 TestCase 类，也不得子类化一个带测试方法且已被收集的
TestCase（共享夹具放进不含测试方法的基类或 mixin）。`test_test_case_repository` 的守卫按 canonical
discovery 的真实收集来源检查这一点，并要求每个已发现模块顶层定义的、带测试方法的 TestCase 类仍由该
模块收集；`test_change_aware_test_runner` 要求 manifest 中列出原借用模块的每个映射项同时列出其定义
模块，使 related 选测保留原来经借用顺带运行的类。去掉的只是同一测试在同一夹具下的第二次执行，不删除、
合并或跳过任何测试方法、subTest 或断言；详见 `CHANGE_AWARE_TESTING.md` 的「2026-11-06 canonical
discovery 去重（G1，DEV 落地）」。

历史 S direct/workflow 重放夹具（`test_public_s_phase_contract`、`test_public_s_phase_workflow`）各自只在
本 unittest 模块执行期间缓存私有 checkout；模块结束时由该模块的 `tearDownModule` 清理它拥有的
TemporaryDirectory、注销正常退出回调并清空缓存，测试成功、失败或 checkout 中途失败都一样。两个模块
各用各的 checkout，只清理自己拥有的根，不按路径前缀删别的目录。清理失败作为测试错误传播并保留 owner，
不得隐藏或宣布已清理。树内 TMPDIR 的真实历史重放之后仍须通过原规范目录检查，而且该 TMPDIR 下不留
任何 `test_*.py`：规范目录扫描已有的嵌入 checkout 排除不作为夹具残留的放行理由；不得给 outputs 或
临时名字加扫描豁免，也不得把夹具移到树外来掩盖残留。这些对照在
`test_test_case_repository.HistoricalSFixtureLifecycleContracts`（v3.1.8 WP-7，TEST `2ba0704`），
说明见 `CHANGE_AWARE_TESTING.md` 的「历史 S 回放夹具的模块生命周期」。

本目录中的自动化测试不连接设备、不修改项目运行数据，重点检查跨目录接口，而不是替代
真实交换机、Docker 或端到端部署测试。

initial-setup 严格管理路径与口令策略测试使用两项私有前置输入；它们只按路径提供，不进入 Git、生产包、
普通日志、argv、env 或断言消息，缺失、身份不符或后端不可用都是 FIXTURE HOLD／前置 ERROR，不是行为
RED，也不 skip、不生成替代向量、不自动安装：

- 原 KAT：操作员显式提供绝对路径 `HTTP_TEST_INITIAL_SETUP_KAT_INPUT`。测试按固定的完整 SHA256 与
  135693 字节核对身份：NOFOLLOW|NONBLOCK 打开、regular、nlink 1，每遍最多读 135694 字节并到真实
  EOF，同一 FD 两遍读取的 9 域身份、命名路径与 SHA 一致；只用 AST 取 PASSWORD、SHA512、YESCRYPT
  三个唯一字符串常量，不 import／exec 该文件，不把固定 crypt 值复制进公开源码。同一解释器还需真实
  原生口令后端（macOS 上为 libxcrypt），经 initial-setup 的 `--_verify-password` worker 资格化。
- 私有夹具：环境变量 `HTTP_TEST_PUBLIC_FIXTURE_INPUT_PATH` 提供绝对定位路径；原内容长度与整份摘要
  独立固定在 `private_public_fixture_input.py` 中，环境变量不能自行授权内容；非私有权限或身份失证
  同样是失败／HOLD。
- 依赖范围：直接取用 KAT 的模块为 `test_initial_setup_target_password_policy`、`test_initial_setup_target_credentials_workflow`、`test_initial_setup_ib_phase_protocol`、`test_initial_setup_management_stage_roles`、`test_initial_setup_explicit_consumer_context`、`test_initial_setup_initial_closed_facts`、`test_eth_jump_transport_contract`、`test_req10b_services_keys_workflow`、`test_ibsw225_managed_outer_guard_workflow`、`test_initial_setup_managed_merge_contract`；
  经导入它们的基类或 helper 间接取用的模块同样依赖（例如 `test_initial_setup_bare_expiry_readonly` 经
  `test_initial_setup_ib_phase_protocol` 的夹具取用），不走严格路径的方法不读取 KAT。取用私有夹具的
  模块为 `test_private_public_fixture_input`、`test_initial_setup_handoff_transport`、`test_initial_setup_pending_diff`、`test_initial_setup_cache_admission_mode_auto_workflow`。现场要求与证据见
  `REAL_ENVIRONMENT.md` 的 `TC-REAL-G1-REQ10BC-STRICT-FIXTURE-001`。

`test_project_image_owned_guard.py` 独立约束项目镜像测试夹具的固定解释器、两个借用原始 FD
及真实 snapshot context 来源。原项目镜像正常/重试 workflow 使用真实 shared/upload installer，
但其 guard 子进程仅消费本次私有目录中的 state/proc；不读取宿主服务状态、不扫描真实 PID，
也不调用 Docker。成功要求原 guard 的真实返回、一次原始 waitpid 见证及无救援的收尾；
目录0755前提显式设置，不依赖启动者的 umask。此夹具不是文件系统沙箱，也不把本机流程
通过当作 Docker/设备验收；现场仍见 `TC-REAL-BUNDLE-PROJECT-001`。

备份命令的固定辅助脚本由 `test_backup_bounded_process.py` 的独立 direct、
`test_backup_bounded_protocol.py` 的原状态/期限/中断合同，以及
`test_backup_bounded_process_workflow.py` 的真实三脚本私有 FD alias census 共同覆盖。
`test_backup_bounded_delivery.py` 固定两辅助脚本的逐字节复制，原 auth workflow 另验证真实
worker 到 collector 路径；文件复制或 isolated 候选通过不等于该业务流程或 full/check 通过。
外层测试调用可使用正式 runner 的 `-B`，内层 launcher 与 Python 测试命令仍保留固定 `-I -B`、私有 FD、
原环境与返回码断言。现场限制及未验证范围见 `TC-REAL-BACKUP-BOUNDED-ANCHOR-001`，仍 NOT RUN。

`test_device_selector_census.py` 是全仓选择器普查（需求文档 R-003 :117；v3.1.7 WP-11）：manifest `scripts` 里的
生产文件凡定义 `--devices`（UFM 是 `--node`），就必须 import `tools.hostname_ranges`。Python 按 AST 找值恰好是这个
字符串的常量（字面的 `add_argument`、元组加循环、手写解析都算，只在报错文字里提到的不算），bash 找以它开头的
`case` 分支、看 `tools.hostname_ranges` 字面。白名单三项各带期限条件，由测试自己判，不成立时要求删掉那一项：
v1 的 `upgrade.py` 与 `tools/ibsw_upgrade_driver.py`（owner 04 Q-023；driver 还在树里时成立，v3.1.9 A6 删 driver、
把 `upgrade2.py` 改名为 `upgrade.py` 后删这两项，改名后的文件要通过普查）；`p2p-to-validation.py`（它的 `--devices`
是 02-devices_config.csv 的路径，help 仍写这个文件名时成立，K5 改名后删）。另有一条用临时目录里的合成文件
钉住识别口径。它扫全仓，manifest 选不到，放在 `baseline_tests` 和全仓普查清单 `census-modules.txt`。

`test_image_context_safety.py` 约束 H1–H4：三份 Docker ignore 的最终、任意深度凭据规则与
DAY0 最小重包含；镜像专用入口扫描物理目录，不能用 manifest 的选择结果证明不存在项目或
凭据文件。AM-1–AM-6 将 gate 的 generated 路径/前缀与最终 ignore 排除绑定，四个构建支持
文件的 path_rules 必须实际选中本模块；DAY0 重包含精确限定三个规则。共享凭据词表覆盖
ASCII 大小写变体、备份、私钥容器及 SSH 私钥名字；模板 output/lock/history 不能被重包含。
普通 live manifest 校验仍允许 DAY0 项目，并在生成时排除运行时与凭据名字。
AM-7–AM-9 从 setup/activation 共用的 producer 表生成全部固定运行时绑定 fixture，并对实际
producer 的名称/目标消费做覆盖断言；允许 controls 仍为独立清单。共享 image-only host-state
词表生成三份 ignore 最终拒绝块并驱动物理 gate，拒绝 named 子树入口及后代、动态 sample、
generated monitor HTML 和 reference-only 内容。测试覆盖普通文件、合成项目 resolving 与
dangling symlink 三种形态，不把历史 17 路径清单视作完整性证明；
不再用 Python glob 模拟 Docker。显式设置 `HTTP_TEST_SYNTHETIC_DOCKER=1` 时，仅把新建
临时目录中的无害 marker、一份 ignore 文本与其 package/activate 生成的 manifest 送入
本机 BuildKit 的 `FROM scratch / COPY`；三入口 × 三形态的 terminal 集合扣除唯一 manifest
载体，须同时等于 package-generated 路径集和独立允许集合；named 子树空入口也必须消失。再执行
physical + manifest gate。绝不把仓库、项目数据或凭据作为构建上下文。默认不执行 Docker，此项
skip 是 `TC-REAL-IMAGE-CONTEXT-001` 的未执行证据，不是通过；legacy builder 另行验收。

Cumulus QoS、MLAG、snippet 与跨平台 workflow 共用 `module_loader.py`：只按对象身份移除
loader 自己插入的 sys.path 项，保留模块自己声明的路径，保证真实 lazy AIR import 仍可达。
手册参数清单无数量截断；独立测试同时固定 load 的 `--type` 兼容别名不会因增加参数而消失。

`source_tools_fixture.copy_source_tools` 供 gib 与 tlrt 各一处 fixture 复制使用：普通源码文件
继续用 `copytree`/`copy2` 保留字节、mode、mtime 和目标已存在时的失败；只排除独立字面清单
中的三条 analyzer 运行期输出路径，并与生产声明交叉核对。其他 symlink 和 symlinked
tools 根必须拒绝，不复制操作员运行数据，不修改原 cleanup。它不是生产安全边界复制器，
也不替代原 held-FD/authority 校验；`test_source_tools_fixture_contract` 固定这两处调用。

四类交付制品的自动化与真实环境分工见
[《四类交付制品与 2026-12 部署流程》](../docs/deployment/BUNDLE_WORKFLOWS.md)。

## 变更感知测试治理

完整机制和退出码见 [CHANGE_AWARE_TESTING.md](CHANGE_AWARE_TESTING.md)。
`test_runner_preflight.py` 覆盖 PF1–4：复用 public authority 的同一干净提交判定，保留固定
历史模块的原合同，并按有效选测做本机 loopback bind/close 能力检查。独立 direct 与真实
临时 Git 仓库的 runner CLI workflow 验证失败先于子进程和 ledger 写入；只读模式不增加
网络要求。内容相同但 Git stat 信息陈旧时须显式运行 `git status` 后重跑；linked worktree
须回到 main checkout。watch 不重试同一失败字节状态，权限或 Git 状态修复后必须重启。
`--preflight` 不是测试证明或验收；H 及发布门禁保留。真实 OS 完整矩阵是 macOS/Linux 各自
允许/拒绝 loopback，未执行的行保持 REAL_ENV OPEN。
受管脚本、canonical 目标和软链接 alias 的数量由当前 manifest 与工作树动态推导；使用
`run_related_tests.py --list` 查看当前值，不在文档中维护容易过期的快照。
runner 每次运行都会重新发现生产脚本，并实时校验每个路径都有 direct 测试
映射、至少一个覆盖多个真实脚本的 workflow/scenario，以及正确的 canonical target。新增脚本
没有完整映射时会 fail closed。

manifest 还把 Cumulus `03-templates-j2/*.yaml.j2` 与 Cumulus/NVOS 配置根的
`default*.yaml` 标为 complete tracked support authorities。runner 只接受正向、仓库相对的
POSIX 直接子项 glob，并通过 held descriptors 校验非链接目录和 single-link regular members；
磁盘新增但未 pinned、pinned 后缺失、特殊文件、symlink/hardlink 或 root/member rebinding
都会阻断证明。生成的 `99-output*` 不会因宽泛递归匹配误入 authority。模板闭包另由不可跳过的
Jinja 测试锁定静态 include/import/from-import/extends 引用及 cycle 拒绝，默认文件则由完整
literal semantic oracle 锁定。上述任一 authority byte 变化会使旧 full-suite attestation
过期；related 测试不会被提升为 eager full，也不能铸造或沿用 stale full proof。

开发期间建议持续观察；普通单次运行会根据已批准 SHA-256 自动选择受影响的 direct 与
workflow/scenario 测试，并且只有全部通过才更新批准哈希：

```bash
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --watch --interval 2 -v
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py -v
```

全部 `test_*.py` 还在同一份 manifest 中归入互斥的主测试域（以 `--list-suites` 的输出为准）。先查看完整目录，再按域执行；
`--suite` 可重复，用于一次合并多个域：

```bash
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --list-suites
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --suite deployment-runtime -v
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --suite packaging-sync --suite repository-governance -v
```

分类运行不会更新批准哈希，也不会替代发布前的全量门禁。新增测试模块若没有主分类、属于多个
主分类，或分类引用了不存在的模块，manifest 校验都会 fail closed。

正式发布需要一份绑定当前源码、测试、manifest 和 Python/平台身份的全量回归证明。本机
macOS 正式 `DAY0-Prepare/11-load.py` 先解析并拒绝互相冲突的纯命令行参数，再在生成项目文件前只读执行
`--check --require-full`：精确证明有效就直接复用；只有返回 4（受管字节未批准）或 5（证明缺失、过期或环境不一致）
才执行一次全量回归，其他错误 fail closed；成功后做只读逐字节复核。`DAY0-Prepare/<项目>` 输入和运行输出不属于
代码治理快照，只改这些不会使证明失效，但每次 load 仍完整执行项目输入、生成和发布门禁（M01，2026-11-07 落地）。
也可以单独执行以下治理命令生成及检查证明：

```bash
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --all -v
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -B test_cases/run_related_tests.py --check --require-full
```

macOS 上另有 opt-in 的两阶段分片全量（候选，见 `CHANGE_AWARE_TESTING.md` 2026-10-23
「opt-in 两阶段分片全量」小节）：`--all --sharded ABSOLUTE_NEW_DIR [-v]` 按受管计划
`test_cases/full_shard_plan.json` 在私有 APFS clone 中并行运行阶段 A 车道，再单独运行唯一的
阶段 B 安静车道；每个 canonical 用例必须恰好执行一次，跳过项必须是 canonical 枚举（沿用协调器
TMPDIR）得到的装饰器跳过、或计划 `runtime_skips` 以相同原因列出的运行时跳过，任何失败、阻断性遗留
（tracked 变化、未跟踪且未忽略的文件、clone 未通过串行运行后的 manifest 与 snapshot 复核）、被忽略文件
出现计划 `leftover_allowlist` 未审阅的变化、残留、期限或清理问题都
返回 1 并把证据留在仓库外的 `ABSOLUTE_NEW_DIR`；被审阅形态的被忽略文件与车道 TMPDIR 内容只逐车道记入
审计；阶段 A 只有测试失败或未审阅的被忽略文件变化时仍运行阶段 B，runner 能直接检出的隔离或门禁问题才跳过
阶段 B。`TMPDIR` 与 `ABSOLUTE_NEW_DIR` 都不得位于 `/tmp`、`/var/tmp` 之下，宜放在一个不被其他进程当作
TMPDIR、运行期间无人写入的专用父目录下；主 checkout 开跑前须已有空的被忽略文件 `.deployment.lock` 与
`monitor/.generate-monitor-html.lock`（2026-10-24 S0 修订）。成功时写入与串行 `--all` 逐字节相同的证明，
执行形态只记在 `ABSOLUTE_NEW_DIR/audit.json`。它不能与 `--validation-only` 等其他模式同用；
与串行相同，主 checkout 须带有 `refs/remotes/origin/v2` 且第一父链无 merge，车道 clone 原样继承这些引用、从不 fetch。`TC-REAL-FULL-SHARD-001` 的专用会话同版对照已于 2026-11-07 在 DEV 上完成（两对，见该卡），分片运行可签发正式证明。

发布前合同是：生产行为变更必须先或同时更新独立测试预期；确认
`script_test_manifest.json` 的 direct 与 workflow 映射；执行 `--all` 并全部通过；随后执行
`--check --require-full`，确认源码、测试、manifest、执行环境和批准状态仍是同一组精确身份。
2026-09-28 的 REQ10C 窄例外（ISSUE-0016 的三个已知 FAIL）已随 initial-setup 的 `--auto` 在 v3.1.3
退役。AIR/prod 验证同样要求全部通过：`failures=0`、`errors=0`，原有四项真实环境 skip 的身份不可
增加或替换。使用 `--all --validation-only` 运行全量，并用 `--check --require-full --validation-only`
复核；正式 AIR/prod 验证 load/sync/package 必须各自显式传 `--validation-only`。validation-only
证明与普通发布证明严格区分，普通 `--check --require-full` 拒绝它，它不能作为最终发布证明。
`sync-code.py` 与 `tar-for-upload.py` 只复核并复用这份证明，不会运行全量测试；证明缺失、过期
或执行环境不匹配时必须要求重新完成本机正式 load，并在任何打包或远端连接前停止。Linux
管理服务器 load 与 macOS `--dry-run` 不运行开发测试。任一步失败都必须阻断
`sync-code`、`tar-for-upload --deploy` 和正式部署。runner 只负责选测、执行及成功后的批准哈希
更新，绝不会根据实现自动重写断言；禁止通过弱化、跳过或删除测试来接受失败。

全量证明机器的前置条件：本机 macOS 的正式全量证明用 `/usr/bin/python3`（CLT 3.9，owner
2026-10-24 决定）运行，它不是 venv；而 F01 的生产 SSH SDK 身份检查
（`tools/f01_ssh_dependency_identity.py`，保持不变）只在隔离 venv 中成立。因此运行正式 load／全量
测试的用户必须先有自己的 `~/.venvs/http/ibsw-upgrade`，在仓库根目录执行一次：

```bash
/usr/bin/python3 infra/deps.py install --target venv-ibsw-upgrade
/usr/bin/python3 infra/deps.py check --target venv-ibsw-upgrade
```

macOS 使用哈希清单 `infra/requirements-ibsw-upgrade-macos-cp39.txt`（CPython 3.9、Apple Silicon
arm64，版本与 Linux 清单相同），安装需要 PyPI 访问；Intel Mac 不受支持。`deps.py check` 和 install
复用已有 venv 时只核对平台与 python 版本，不把 venv 绑定到某一个基解释器（pyenv 或 Homebrew 的 3.9 arm64
venv 也会通过）；这一绑定只由 `test_cases/f01_sdk_venv.py` 在测试时强制。需要该身份的 F01 测试由
`test_cases/f01_sdk_venv.py` 的 `@sdk_identity_test` 标记：只有 runner 本身就是这个 venv 时才在进程内
运行；否则用该 venv 的解释器在子进程中运行同一个测试 ID，断言不变。子进程必须先证明生产身份，并且
必须就是证明解释器的 venv：base_prefix（realpath）、`sys.version_info[:3]`、
`sys.implementation.cache_tag` 和 `platform.machine()` 都与父进程一致，然后恰好通过这一个测试。venv
缺失、断链、不能证明身份、由其他基解释器创建，或子进程有任何失败、错误、跳过、超时时，测试失败并给出
上述安装命令，绝不 skip；子进程在独立会话中运行，超时会杀掉整个进程组。

manifest 校验还会直接加载并合并三份真实部署选择器：`sync-code.py` 的根目录同步选择、
`infra/docker/activate.py` 的镜像源码选择，以及 `_package_common.py` 的归档源码选择。任一选择器
缺失、无法加载或返回非法路径属于配置错误；成功选择出的路径若不在 `scripts` 与
`tracked_support` 的并集中，则属于未受管部署权威。两类错误都在读取或更新批准 ledger 之前
fail closed，`--check --require-full`、`--list` 与 `--list-suites` 也不能绕过。

## 新功能、流程和场景的补充规则

REQ7 联测的夹具必须保留当前原生 context 的完整可 seek 字节，阶段 trace 只能追加见证，
不能重建过期的 pipe 图像。
W-1 的跨库 mutation summary 按导入来源区分原生 `os.close` 与同名写入函数；
namespace 重绑定、嵌套 import/global、属性写入和未知回调逃逸仍拒绝，不能按 basename
豁免真实写者。私有 FD 生命周期、真实两脚本 replace、失败安全与冷读取有独立见证。
这些修复只闭合相应联测机制，不代表 REQ7、H 或同树正式 full 整体通过。

`test_req19_infra_log_contract.py` 和 `test_req19_infra_log_workflow.py` 覆盖第八个
`99-output-infra` 骨架、四状态日志根、规范项目归属、无覆盖迁移与中断恢复，以及真实
setup → deploy/probe/collector 和项目重指后的写者归属。2026-10-07 owner 限定真实目录
迁移仅支持同文件系统；源根/父目录、目标根和两侧嵌套对象跨设备时，必须在凭据发布与
首次转移前明确 `EXDEV`，空源也拒绝，已有恢复凭据和已复制对象保留。设备身份注入不等于
真实挂载卷、断电或冷启动验收，`TC-REAL-REQ19-INFRA-LOG-RECOVERY-001` 仍 NOT RUN。

shell 采集的便携 timeout 测试替身以同一监督者持有命令、计时和 finally 回收责任；
就绪屏障失败或监督者自身出错时也必须终止并回收私有命令，不能留下无截止时间的命令。
`test_monitor_authority_semantic_workflow.py` 以独立的缺失就绪及监督者故障负例约束该清理路径；
另以固定参数、标准输入/输出/错误和非零状态约束 shell 函数替身的兼容执行。
原采集时间上界、输出/token 拒绝和 holder 存活断言
保持不变，不以单项 PASS 推断全量超时的根因已闭合。

Monitor FIFO reader 清理候选保留原 4 秒 whole workflow、11 秒 reader/producer、
4097 字节上限、stderr 与真实 detached holder 清理断言。只保护两个已绑定 timeout
reader 的实际直接只读子进程；任何 holder 文件、FIFO 写端、O_PATH、未知或漂移身份
仍保守拒绝。proc-table 独立模型覆盖三份原函数，采用字面正负预期，绝不读真实 proc
或发送真实信号；模型的身份观察 UNKNOWN 必须 sticky，不能因随后匹配而消失。
这些模型不是 Linux 原生 /proc、完整 Monitor 真实流程、root 场景或 full/check 证明。
原生三脚本插桩失败、模型前置错误与正常断言失败各保留原件；未知状态不计 PASS。

K 设置与本地提交的两进程 workflow 由父夹具持有全部私有子进程，第二次启动失败、
就绪屏障失败或断言失败时，先终止并回收自己创建的子进程，再清理私有目录并保留
子进程 stderr 阶段证据。子进程只能等待父夹具明确释放，不能以自己的五秒计时先释放
锁或退出；父夹具原有五秒就绪、十秒/八秒 communicate 和 0.15 秒互斥断言不变。
本地锁的第二进程还必须实际到达尝试锁的屏障，才开始互斥观察，避免未启动的进程
制造空洞 PASS。两个现有 workflow 模块中的独立故障测试覆盖启动故障、就绪超时、
延迟兄弟启动和锁尝试屏障。此夹具修复不证明原全量的就绪超时根因已闭合；
必须继续按失败阶段诊断，不能用单项通过或未变化的重复 full 代替根因证据。

`test_config_sync_authority.py` 的方法 V2 后端与手工 replace-config V1 分开：
本地代次、固定私有 receipt、writer witness 和失败 veto 不依赖 reporter 墙钟。
V2 最大合法 canonical 成功/失败夹具分别是独立推导的 2270/14134 B，有限 wire
上界为 16 KiB；缩小到正例以下必须使 ACCEPTED 断言失败。真实 writer/reader →
monitor JSON/HTML 负向流程确认该后端不能借旧九阶段或手工应用收据取得完成资格。
ZTP monitor 的实际周期在 SSH 提交前铸造本地 pending 方法代次，采集后重新核验
当前 parent → child manifest/marker → 本设备 YAML 与 global/CSV 输入绑定。
同一 BatchMode 会话的身份、live digest 和闭合来源收据仍须逐项比较 DNS、NTP、
timezone、key 等请求配置；配置或绑定漂移只发布 failed/veto，不能借旧成功日志晋升。
读取器以 held descriptors 检查项目根/目录链与叶文件的 owner/mode/no-follow、
single-link、有限读取及前后重绑定；Cumulus 与 NVOS 分别使用现有 eth/ib_nvl 输出。
`test_manual_applied_config.py` direct 和 `test_config_sync_authority_workflow.py`
真实 load → collect → method journal → report/HTML 流程覆盖这些正负例。
initial-setup 另有标准库独立只读观察：同一 public-key-only BatchMode 会话读取
hostname/eth0 MAC、当前 Day-0/services 和 authorized_keys，与调用前冻结的逐设备
预期比较。管理私钥采用 owned 0600 single-link/no-follow held FD，观察后核验身份；
stdout/stderr 共享 8 MiB 上限并受单一 deadline 约束，不在捕获结束后才限制大小。
direct 覆盖漂移、冲突、期望中途修改、密钥替换和不安全文件；真实脚本 workflow
执行 cache → batch shell → V2 generation/veto，下一轮缺失密钥必须撤销旧成功。
现有 key-possession 的 `ssh true` 保持原合同，不作为配置证明。
管理入口 `python3 ztp/config_sync_authority.py --project <project> -- <initial-setup arguments>`
通过可选周期对象接入原 initial-setup main；显式 `--apply` 和逐 IB 的 `config_method=initial-setup`
在 report/cache/authority 写入前验证，eth_jump 仅为 transport。项目输入必须位于显式项目内，
代码从仓库加载，global/publickey 从该项目的 `infiniband/bringup/xdr-initial-setup` 读取，
不能靠脚本 `__file__` 指向项目来隐式取得输入。管理 CLI 可用 `--tool-inputs <project-dir>`
显式选择项目内的其他 global/publickey 布局（包括 `99-output-ib_nvl/bringup/xdr-initial-setup`）；
该目录必须已存在且受当前 UID 所有、不可组/全局写入，外部目录或外链在 leaf 输出前拒绝。
tool 根还必须有 `infra-neutral.conf`，它是受管运行唯一的中性服务来源（不回退到项目 `infra/`）。缺省 tool 根
（`<项目>/infiniband/bringup/xdr-initial-setup`）的这份由 setup 在准备步骤从 `infra/infra-neutral.conf` 生成，
内容不同就原子替换（v3.1.2 D-3，`test_infra_neutral_producer.py` direct、`test_infra_neutral_producer_workflow.py`
真实 setup → 受管消费方）；`--tool-inputs` 指定的目录仍须自带。它必须是
regular、非符号链接、单链接、当前 UID 所有、不可组/全局写入、有大小上限，内容满足 initial-setup
自身的 DNS/NTP/TIMEZONE 语法；准入在任何输出前检查，start、每次 complete 与缓存复用时都重新核对
同一身份，缺失或不合格即拒绝。
此选项只选择数据，不加载其中的代码。真实管理 CLI 的五轮流程覆盖缺省及显式布局。
受管 CLI 在进入 leaf 前取得仓库的共享部署锁，并持有到方法撤销与报告清理结束；
load/setup/unsetup 的排他锁期间拒绝入口，不在拆除窗口重新授予成功。
direct 覆盖实际 flock 的共享兼容、排他拒绝、异常释放；真实 unsetup → 撤销 →
受管 CLI → 链接拆除 workflow 验证同一部署锁，不接触本地主树的运行锁或真实设备。
受管 leaf 在建立 report/cache/snapshot 或方法代次前，验证 CSV/P2P 的项目内有限输入像，
并检查全部输出路径和现有父目录仍属于该显式项目；外部 CSV/P2P、cache/report 或 snapshot
不得先落下输出再报错。该准入只用于显式方法周期，不改变单文件离线 leaf 的路径合同。
由 owned/single-link/no-follow 有限读取绑定，重新验证 cache/parser 后再次核验输入与项目根。
受管 writer 和只读 initial monitor 的 cache/parser 只消费同一次 held 读取捕获的
有限 bytes、mtime 与 canonical 名称，不重新打开项目路径；缺失或坏快照不回退文件系统。
缓存、CSV、P2P、global、公钥在捕获后被换绑到外部文件或 FIFO 的真实解析负例必须拒绝，
保留外部字节且不发布方法权威。默认离线 leaf 仍使用原路径解析合同。
操作前 pending，完成后同会话观察及发布后重读；失败撤销自己的当前代次，不触碰新写者。
默认单文件离线入口不依赖后端、不产生方法权威；REQ10B 密钥探针和 REQ10C 的 cron 条件不变。
initial-setup 消费端原语 `apply_current_initial_method_authority` 只消费操作前捕获的已完成本地代次，
核验本轮闭合身份/配置观察、显式当前输入摘要，并在 held 收据读取后再次核验代次与字节。
缺失、漂移和晚期失败只撤销该原代次；pending 或较新写者不被撤销。它不创建 generation，
不借 bootstrap 来源、不补造九阶段，未尝试设备仍 pending。direct 与 backend → monitor → HTML
流程覆盖正向、漂移、晚期读取错误、较新写者和完成拒绝。
`monitor_once` 接入此原语：显式 `--initial-target-cache`、`--initial-device-csv`、
`--initial-p2p`、`--initial-tool-inputs` 四项绑定项目内当前 cache/CSV/P2P/global/publickey，
并绑定监控设备 CSV；缺输入不回退。实际 observer 前后及收据读取后复核输入，
操作前捕获原本地代次，不创建新代次。坏 JSON、observer 错误、清单或配置中途变化均拒绝。
真实本地 BatchMode shell → readonly 输入 → backend/monitor 流程另验证配置和密钥漂移，
不把保存的报告作为观察传入；管理监控 main workflow 只替代设备 I/O 与 runtime/release 前提。
项目 `02-unsetup.py` 在删除托管链接/清单前撤销现有 manual V1 和方法 V2 当前权威；
先核验所有历史，不创建缺失目录/锁，不删除旧回执、不新建代次。历史不安全、HOLD、
并发新写者或设备集合变化均拒绝；失败保留链接/清单，已撤销状态不恢复为旧成功。
dry-run 不撤销。direct 与真实 backend → unsetup 流程采用本地临时项目，
runtime/cron 清理前提被显式替代，未操作真实服务或 crontab。
这不补造其他九阶段，也不代表 F02 整体验收；完整方法
生命周期仍需继续实现、测试，真机保持 `REAL_ENVIRONMENT.md` 的 NOT RUN。

1. 功能或缺陷修复必须先在 `test_<area>.py` 中增加可稳定复现的案例，再修改实现。
2. 单函数行为写 unit/contract case；跨文件提交与回滚写 transaction case；跨 DHCP、Apache、
   monitor、worker 或设备身份边界的行为写 integration/scenario case。
3. 无法在本机安全执行的步骤不能省略，必须按 [CASE_TEMPLATE.md](CASE_TEMPLATE.md) 写入
   [REAL_ENVIRONMENT.md](REAL_ENVIRONMENT.md)，记录前置条件、证据、清理和是否具有破坏性。
4. 每个自动化文件必须有模块 docstring，并能被下面的统一 discovery 命令发现。
5. 测试数据只放本目录或运行时临时目录；案例库永远不进入 upload/sync 部署包。
6. 行为、流程、场景或文档合同变化时，要同时更新相应案例和本 README。
7. 每个受管脚本还必须在 `script_test_manifest.json` 中同时拥有 direct 和 workflow/scenario
   映射；新增脚本在映射和测试齐全前必须保持 fail closed。

## 在整体架构中的位置

`test_docker_management_ssh_key.py` 同时覆盖固定管理密钥的 direct 与多脚本 lifecycle workflow。
进程清理的 group-observer 案例将 ESRCH 与 EPERM/EIO/EACCES 分开：只有 ESRCH 是完成，EPERM
只允许在原有单一 2 秒期限内继续确认，其它错误立即 fail closed。持续未确认的实际 reconcile
失败路径必须在同一案例中证明 selector/pipes 关闭且未发布 canonical key pair。原有真实
endless/oversize/held-pipe 断言不放宽；单项通过不代表 fixed100、全量或 Linux/root 门禁已完成。
M2 另外固定 kill#1→非回收退出观察→保留锚点的 kill#2→wait→最终 ESRCH 顺序，并使用真实
same-session 晚加入子进程证明第二次信号不可省略。Linux waitid 必须同时携带 WNOWAIT/WNOHANG；
Darwin 验证 kevent 身份、EV_ERROR 和晚注册 ESRCH 的正向 PID0 锚点，不能只认回显 NOTE_EXIT。
所有观察/等待共用单一期限；不支持的平台与非默认 SIGCHLD 在 Popen 前拒绝，helper 必须是 sole
reaper。成功启动窗口同样断言不调用 signal.signal；kqueue 的 timeout 参数不得超过共享期限剩余量，
首个 SIGKILL 返回 EPERM 仍须经过退出观察与第二个 SIGKILL，首个 ESRCH 则以调用次数断言禁止
后续组信号。reap 超时保留此前 cleanup 失败的异常 cause。helper 自身轮询上限 10ms，
Popen.wait 的内部退避不是同一轮询承诺，但仍受同一期限约束。
异常路径在真实 reconcile 的 pre-publication 链证明资源关闭与无 key publication；post-link
验证失败可留下 canonical leaves，保留现场而不自动删除。回收后禁止再次组信号。

本目录验证公共模块之间的静态合同和安全边界，适合每次代码同步前快速执行；它不替代
管理服务器 load、Docker infra、AIR simulation 或真实设备闭环。用户流程以
根目录 `USER_MANUAL.md` 为准，失败时再回到对应模块 README 定位接口。

`test_project_contracts.py` 是跨目录契约主入口，按功能契约分组加载各目录模块。
`test_load_release_transaction.py` 在隔离临时目录中验证 load 的统一 release：只有 DHCP 与
Cumulus/NVOS 子 manifest 的设备身份、真实 YAML hash、完整 MAC 链接集合、effective default
及 DHCP 输出都匹配当前输入时才发布 parent release；旧 `latest_yaml`、篡改 YAML/链接或
生成后被修改的 DHCP 文件必须被拒绝。测试还要求 infra 延迟服务激活，
`current-release.json` 只在 `/etc/dhcp` staging/事务安装成功之后原子提交；失败时恢复旧 DHCP
文件、旧 YAML latest 和进入启动阶段前的服务状态，不能把已验证但尚未安装的 parent 当作
current。由于 child manifest 尚无输入来源证明，非 dry-run `--skip-generate` 必须在任何状态
修改前失败。

同一模块还覆盖端到端 deployment scope：默认 `all` 同时生成 Production/AIR；`prod` 只发布
Production Cumulus/IB/NVL；`air` 只发布 AIR DHCP/YAML/release，并只临时渲染 AIR full profile
实际引用的 Production 来源；单独指定 `mini` 会自动选择 AIR scope 和 `eth`，显式 `prod+mini`
必须在本机全量测试启动前失败。scope 必须逐段写入 child/parent
manifest，monitor `auto` 仅继承明确的 `air`/`prod`，冲突组合在锁和任何项目写入前 fail closed。

`test_mlag_evpn_generation.py` 覆盖 Cumulus MLAG 与 EVPN-MH 的互斥边界：MLAG 设备只保留
EVPN 控制平面，非 MLAG 设备继续启用 EVPN multihoming；同设备混合两种冗余模式会在 CSV、
legacy/nested bond 预处理及跨 `set` 的最终 YAML 门禁中失败。跨模块案例通过真实 Border 父模板
和 `generate_all()` 验证 MLAG 输出，再经过发布规范化并与 `nv config show` 比较；MLAG 输入若
选到不能生成 MLAG 配置的模板也会在发布前失败。测试还确认 MLAG `peerlink` 只生成
成员和 `type: peerlink`，不显式配置 `bridge`/`vlan`；它依靠 VLAN-aware bridge 的默认行为
继承 `br_default` 的全部业务 VLAN，`peerlink.4094` 仍作为独立控制子接口生成。

`test_terminal_l2_stp_generation.py` 覆盖 schema v2 终端二层端口的 STP 防环策略：生成器自动为带
`bridge` 配置的独立二层 `swp` 或逻辑二层 `bond` 生成版本匹配的枚举；Cumulus 5.14 及以前为
`admin-edge: on`/`bpdu-guard: on`，5.15 及以后为
`admin-edge: enabled`/`bpdu-guard: enabled`，CSV 不增加策略字段。版本缺失或无法识别、跨 `set`
片段的 `stp` 非 mapping 覆盖均 fail closed。routed BGP 接口、peerlink 和 bond member 保持无
Edge/Guard；`oobofoob-leaf` 的 `bond49b51`、`oobofoob-spine` 的 `bond1` 到 `bond11`
作为普通 STP 交换机互联固定排除。冲突值、排除接口上的 Edge/Guard 和合格目标缺失配置
都会安全拒绝。workflow 覆盖真实 CSV→91-devices→配置生成、发布规范化、
`nv config show` 比较以及 Feedback 不向 CSV 回写派生策略字段。

`test_qos_evpn_uplink_generation.py` 覆盖 Border/TAN RoCE QoS 与 EVPN-MH BGP uplink：
Border 只选择普通父物理口，TAN（排除 `tan-cp-1gleaf`）只选择 breakout 子接口，逻辑
bond 不得配置 PFC watchdog；任何启用 EVPN-MH 的模板都必须为每个接口型 BGP neighbor
配置 uplink，并排除 `peerlink.4094`。该模块同时运行真实 Border generator → publisher →
manual runtime/latest 比较；`test_v2_generation_flow.py` 还覆盖真实 v2 TAN breakout 流程。

`test_v2_project_schema.py` 是 schema v2 的单模块合同：版本选择、零到多个普通/EVPN
重复字段组、严格行宽、全局 VRR 按 VRF+VLAN 推导与四位十进制 VLAN-to-MAC 编码、
locally-administered/低 16 bit 基址门禁、standalone SVI、
两种 SVI/VRR + DHCP relay 模式、
Border-only `/29` 高低三地址分区与 VRR±3 next-hop、`/native` 语义、local/MLAG/EVPN
bond 分组以及引用完整性都必须 fail closed；非 Border 模板不受 `/29` 半区策略约束。
`test_v2_generation_flow.py` 在临时项目中串联真实 setup、load、DHCP、Cumulus/NVOS 解析器、
全部具体 Jinja 模板与发布规范化，验证重复 VLAN 不被模板丢弃、单 native VLAN 仍为 trunk、
设备可以没有任何 VLAN 组，并要求等价 v1/v2 管理清单生成逐字节相同的 DHCP 运行文件。
该流程还锁定管理 Docker API 的版本化语法：只有 Cumulus 5.17.x 和 5.18.x 生成的
`system.docker` 只保留 `vrf: mgmt`，不得再生成 `state: enabled`；包括 5.16.x 在内的
其他版本继续保留原语法。
该流程还把真实生成 YAML 再送入 Feedback，验证重复组、native、bond 与派生 VRR 运行态证据
能够回环；Border 只把唯一 `/29` SVI 用于自动默认路由，非 `/29` SVI 不触发规则，
错误半区、多个 `/29` 候选或无效默认下一跳必须在发布目录创建前阻断，
maximum/minimum 两种方向必须分别渲染 N+3/N+4。setup 的 direct case 同时
覆盖未声明 bond 引用、`|` 对齐/MAC 规则和未使用声明 warning；若 `bond_ports` 为空，
遗留的 `bond_type`/`bond_mac` 只产生 warning 且生成器忽略它们，但 VLAN 对未声明 bond
的引用仍必须阻断。
同一 VRF/VLAN 混用共享 gateway 与其他 SVI 地址时，生成器必须在写入任何派生 VRR 字段前
按网段和策略指出共享 gateway、异常 hostname、CSV 行号、字段组及实际地址；该主错误不得被
后续“缺少 vrr_mac”的派生校验掩盖，失败时也不得留下部分 VLAN 已推导、部分未推导的模型。

版本化网页 User Manual 的合同由 `test_project_contracts.py`、upload 与 sync workflow 共同覆盖：
首页必须提供离线入口；V1、V2、V3-dev 均以 Release Notes 开篇，并按目录/文件、逐脚本使用说明、
总体流程、受支持场景、测试验收和故障恢复组织；每个操作入口必须独立写明用途、运行位置、
使用场景、典型用法和是否允许直接执行。场景名称和后端边界使用独立预期，不从页面实现反向
生成。`tools/update-user-manual.py` 的完整目录必须精确覆盖当前 Git tracked 与 untracked/nonignored
文件；每个文件独立说明类别、作用和维护/生成责任，被忽略的大型项目数据、镜像、缓存和运行态
按受控路径模式说明。全部 `.py`、`.sh`、`.cgi`（包括 operator、worker、CGI、内部库和测试）
必须逐项说明是否可直接运行、环境、场景、前置条件、语法、参数、输入输出、成功判据、失败恢复
和示例。V2 Native 主路径必须给出可复制的项目创建、本机 load/full proof、直连/relay 发布、
服务器 load、验收、sync、收集/backup、download/import 和 unload runbook；尚未取得成功真机证据的
Docker 必须标成未准入，不能出现可复制的生产部署命令。生成器 `--check`、真实 upload archive
与增量 sync 还必须证明发布的是同一份当前 `user-manual.html`。

覆盖内容：DAY0 模板输出骨架和 DHCP 唯一性、setup 管理的 monitor global 链接、项目时区、
ibdiagnet 报告发现、首页本地链接、upload/sync 人工备份过滤，以及 Ubuntu 24.04 双架构离线
仓库布局。

Docker operator 合同还覆盖参数化 init：它必须从显式 project/scope 生成 root 私有、single-link、
不可覆盖的 `infra-runtime.conf`，AIR mini 自动固定 Ethernet。`image-export`（兼容别名
`build-export`）必须在同架构联网构建端冻结 source manifest，两次验证 immutable generic image
identity，原子输出 image tar、`image-metadata.json` 与两项 `SHA256SUMS`，且不得读取项目/runtime、
启动、停止、load 或激活服务容器。项目 upload release 必须由 `tar-for-upload.py --relay-bundle`
独立生成，并与 matching installer、upload metadata 和摘要一起发布；shared artifact 与可选
bootstrap-only project image 也各自独立。目标端逐目录校验、由 installer 应用 release、一次
`docker load` 并使用完整 image ID 执行 `deploy-preloaded`。测试必须证明 upload/live release 可在
runtime contract 与 image-coupled 记录匹配时比 generic image 新，也必须证明 coupled drift、非法
compatibility JSON、Mac UID/GID 泄漏和私有 staging 残留都 fail closed。

部署场景测试按位置、后端和操作类型三条轴组合：Mac 只生成/测试；adapter 直通 Ubuntu VM 后与
远端 Ubuntu 共享 Native/Docker 合同；可直连目标区分 Native、Docker 在线 build 和 Docker
预构建；可信中转分别验证这三种后端入口。每一组合还要覆盖首次部署、source update、同一
Service IP 换接口、Service IP 地址值改变、重启和事务中断。中转不把 `sync-code.py` 当作离线
增量包，Native 离线 apps 与 Docker image bundle 也不能互相替代。自动化锁定命令和 fail-closed
边界，真实 adapter、DORA、重启、架构与物理设备证据登记在对应 `TC-REAL-*` 案例。

还覆盖 AIR 行在统一设备清单末尾的原子重建与幂等性、旧 AIR 清单退役，以及 ZTP 状态默认
同时处理 Production/AIR、显式 scope 才筛选单一环境，以及共享 IP 必须按实际 DHCP MAC
唯一归属环境的契约。

新身份/DHCP 契约覆盖：AIR JSON 的 hostname/eth0 MAC 为权威，AIR-only Cumulus 必须生成
“effective default + hostname”的 baseline YAML 与完整 12 位 MAC 链接；Production 未绑定
Cumulus/NVOS 依据 option 60/61/77 仍取得对应 bootstrap，真正 unknown 不取得 ZTP 指令；
ISC DHCP 输出必须直接使用受支持的 option 条件并明确禁止 Kea 风格 `member()`；生命周期日志
中的非零填充 MAC（例如 `2:b:...`）也必须归一化后关联 commit/release/expiry；
`identity_pending` 不生成 host declaration，`transit_dynamic` 不写 `fixed-address`，计划静态
IP 落入动态 range 必须失败。IB/NVL 的 eth0/eth1 MAC 都参与 lease 转正、发布和远端身份匹配。
`dhcp_runtime_inventory.py` 的日志/lease 合并保持只读，临时别名必须包含完整 12 位 MAC；正式
MAC 出现后，当前 hostname 覆盖旧别名并过滤旧 archive 成员。lease 文件先按地址取最后一个
状态块再按 MAC 合并，地址 release/free 或重分配后不会让旧 MAC 继续保留同一 live IP；
`test_dhcp_runtime_reassignment.py` 独立覆盖重分配、无 MAC free 块和 lease 过期。

`test_splitter_profile_breakout.py` 与 `test_splitter_profile_breakout_workflow.py` 约束 REQ-14：
splitter profile 决定 2x/4x/8x 硬件模式，不能按已连接 lane 数缩小。direct 覆盖 BGP、direct VLAN、
bond 及混合角色父口；workflow 使用从 0915 工作簿人工转录、主机名匿名化的 literal 语料，
保留原 sheet/行号与 23 列双行表头位置。源码注释中的 SHA-256 标识转录来源；自动化不读取或
重新校验私有原工作簿。测试串联真实 P2P 推断、物理链路解析、Jinja 渲染和空对端 description
patch，要求保留 8x、最小未用 lane 与零虚假 empty-missing，已接线/空 lane 预期均为独立常量。
案例先建立修复前 RED，再覆盖真实 P2P 入口写入、精确文件名选择、四份输入的 SHA256 绑定、
唯一 JSON/profile key、设备归属歧义、链接文件拒绝、stale map 清空和失败前零生成 staging。
load 默认严格表头检查，只有显式 `--p2p-legacy-columns` 才向真实 producer 传入一次
`--legacy-columns`；携带 AIR policy 不隐含放宽表头。独立测试显式提供 literal profile 输入，
不从 maxsub 反推模式，bond 与非 bond 分支均约束未使用父口不能生成配置。
真实工作簿的 main() 发布证据和 436 父端口的 generate_all() 对账属于树外、单独绑定摘要的私有
证据：前后使用同一当前 consumer，前态仅恢复四处历史模式，后态使用真实 main() sidecar；
它不是历史版本 executable 的重跑，也不是正式 load/实机 PASS。不得用内存 workflow、历史
文件总数或 render() 层对账替代 generate_all() 证据。设备侧风险登记于
`TC-REAL-SPLITTER-PROFILE-001`，owner 接受规则不等于真机 PASS。

`test_air_link_endpoint_contract.py` 同时覆盖 REQ-2 与 REQ-14 的 AIR 依赖合同：
真实 P2P producer 的 `unconnected` / `outbound` 单端链路必须进入真实 YAML consumer，
保留真实 Cumulus `swp` 的接口启动策略，不给 sentinel 或 ZTP server 合成配置。共享 token
仅在 `tools/project_contract.py` 定义，源码扫描和 AST 检查防止两端重复定义；direct 的
literal oracle 独立于该实现。未知字符串、大小写/空白变体、错误类型、两个 sentinel 和不完整
真实 endpoint 必须失败。真实 AIR JSON 的离线验证在私有证据中固定 size/SHA256，并非公开
测试运行时会读取、校验该私有 JSON；历史发布与当前同模型
前后比较分开记录，REQ-2 防火墙端口策略差异不能算作 REQ-14 拆分模式变化。
此后变更涉及 producer artifact 的 consumer 时，第一轮须离线运行至少一次最新适用的真实
artifact 并绑定其摘要；无法安全执行的真机步骤仍登记 REAL_ENVIRONMENT，不能用构造数据冒充。

P2P/AIR 契约还覆盖项目级 `03-air-topology-policy.json`：源 P2P 自连接默认失败关闭，只有
AIR policy 中唯一精确命中的 rewrite 可以替换 AIR edge；LLDPQ 仍保留原始设计链路，节点
allowlist、replacement 和端口集合都必须通过冲突检查。load 把 global 的 Cumulus 版本传入
AIR 生成器，并把 policy hash 纳入 parent release；manual-ZTP 会拒绝发布后新增、修改或删除
该 policy。inventory 中 PDU 的显式分类必须优先于交换机名称启发式，不能生成假 AIR 交换机。
P2P 历史空对端写法必须按完整“设备+端口”端点分类：双端真实才进入物理 LLDPQ DOT；一端
真实、一端为空只进入绑定该 DOT SHA-256 的 description-intent sidecar，并给存在于 YAML 的
接口写入固定 `P2P:----UNUSED-----NO-PEER` 描述；完全未出现在 P2P 的 breakout 补齐端口保持
无 description 的 INFO。部分填写、空意图与真实链路冲突、sidecar 漂移或 sidecar/YAML 不一致
必须独立失败或告警，不能伪造物理 edge。
`test_xlsx_zero_row_fail_closed.py` 与真实 `11-load.py` 配置生成 workflow 还约束 XLSX 提取门禁：
TAN/OOB sheet 的两行表头默认必须成功自动定位，只有显式且仅出现一次的 `--legacy-columns`
才允许使用历史固定列；未识别表头或所有已扫描 sheet 合计提取零行都返回 1，后者必须列出
扫描过的 sheet。开始提取前只删除当前解析后 workbook stem 对应的旧 `*-lldpq.dot` 与
`*-description-intent.json`，因此失败运行不会留下看似可用的旧拓扑，同时不影响其他 workbook
或 AIR 输出；workflow 必须证明 DHCP、交换机配置生成和发布均未继续执行。
AIR DOT 与最终 JSON 的普通、继承及 OOB 节点都必须至少分配 4096 MB 内存，原有更高值不得降低；
`ztp-server` 在两种模板和完整 load workflow 中都必须固定为 8 CPU、8192 MB 内存和 80 GB 存储，
且不能把该专用规格误用到普通交换机。
AIR JSON `positioning` 还必须复用 Ethernet Diagram 的角色、TAN/OOB/OOBofOOB 分区和上游端口排序
语义，在 275 像素网格上稳定生成无重叠的多行坐标；节点或链路输入顺序不得改变结果。

`11-load.py --switch eth|ib|nvl` 的 direct 与 release workflow 必须证明选择器贯穿 devices CSV
平台字段校验、镜像、DHCP、Cumulus/NVOS 生成发布及 parent/child `switch_scope`。默认值为全部
平台；AIR 未显式指定时默认选择 `eth`，AIR+IB/NVL 必须在加锁前失败。单平台成功会退役未选
平台旧 `latest`，后续事务失败必须从快照恢复；不得用未选平台的旧 child release 补齐本轮 parent。
`test_dhcp_switch_scope_preservation.py` 与对应 workflow 进一步约束 DHCP 子事务：显式单平台或
AIR 隐式 Ethernet 只重写所属 `dhcpd_*.hosts`，其余平台文件的字节、inode、mode 和 mtime
保持不变；release manifest 同时记录三族实际声明数与四个输出 SHA-256。候选生成或 manifest
发布失败时，`dhcpd.conf`、所属 host、保留 host 和旧 manifest 必须全部回滚，不能留下跨族半成品。
`tar-for-upload.py` 的首选上传接口为 `PROJECT HOST`，并保留互斥的 `--host` 兼容路径；两种写法
必须生成同一套固定 SSH argv、身份检查、SHA 和远端锁行为。

今日监控回归还覆盖：ZTP 多轮次与 30 秒持续间隔、同网段静态 SVI fallback 的轻量身份探测
（主采集地址绿色，hostname+管理 MAC 双重匹配的备用地址淡绿色，身份错配红色，且完整日志
只采集一次）、
独立 ZTP/Switch 按钮和 worker、Switch Status Auto-Refresh 默认关闭，以及信息收集、配置备份、
持续收集、持续备份四个控制；收集与备份使用独立执行 lane、周期和状态，可以同时运行，跨类型
不会互相阻塞。同类型手工/持续任务共用 10 分钟冷却；启用持续模式时只禁用同类型手工按钮，
两个手工按钮均按“单次执行；开始后不可中断”保持运行中且禁用至终态；两个持续按钮均按
“周期执行；停止只取消后续轮次”排空当前轮。
停止后也不得绕过该类型冷却。停止持续模式只取消后续调度；若当前轮已开始，状态必须保持
“停止中，等待当前任务完成”、不得设置该 lane 的取消事件，同类型手工按钮继续禁用，任务自然
收口后才发布 stopped；worker/Supervisor 整体关闭的有界终止路径除外。持续备份密码只经匿名 FD 和短生命 `SSH_ASKPASS` 子进程环境传递；
单设备不可达或步骤失败必须保留成功设备发布并返回“完成但有警告”及失败设备汇总；全部设备
失败或全局事务错误才返回整体失败。
其他页签保持独立 Auto-Refresh，AIR scope 保留 Ethernet
Diagram、VX/CPU/Disk 解析，以及 optimize 的 AIR/Production 边界和实际 hostname 漂移。
统一页面排序合同还覆盖 ZTP 首个显示 IPv4、完整状态等级、自然名称与缺失值，SPX/IB/NVLink
设备组和端口、十进制/科学计数/温度，以及各表独立 ARIA/刷新持久化状态；真实浏览器验收见
`TC-REAL-MONITOR-SORT-001`。
`test_backup_dialog_clear` 固定配置备份对话框的口令清理：取消（Esc）时、以及 dialog 关闭且已不再打开时
清空输入框；旧的关闭事件在重开之后才到达时不清空新输入。提交仍先取值、清空、关闭，再按手工或持续
模式只发一次 POST，口令只进请求正文，不进日志、URL 或浏览器存储。`test_ztp_sort_restore_headers`
固定刷新后的 ZTP 排序恢复按实际声明的可排序表头及其 kind 准入，不再以第 15 列为固定上界，第 16 列
「总体 / 诊断」也能恢复。`test_config_sync_sort_metadata` 固定配置同步徽标实时刷新时同时写
`data-sort-kind/value/missing/status`，取值与首渲染相同（JS 等级表由 Python `ZTP_SORT_STATUS_RANK`
注入），两行徽标交换后排序与首渲染一致。三个模块检查生成页源码和真实 report/worker/CGI 读写，
不执行页面 JS；浏览器里的 Esc、刷新恢复和实时排序留待真机验收（NOT RUN）。
`test_ztp_group_handoff.py` 独立覆盖 ZTP→Switch 的四组交接：部分类型先完成即先采集、同组
设备全部完成门禁、AIR `pending_eth` 的环境归类、unknown/`pending_nvos` 隔离、单组命令边界、
schema 2 分组签名持久去重与 schema 1 安全重采、单组失败不阻塞兄弟组，以及自动单键和手工
AIR/Production/All 多键冷却语义；所有组仍通过共享锁串行执行。
`test_ztp_group_handoff_display.py` 补充覆盖 `scope=all` 下未归类设备不会被误标为 Production、
自动新完成签名不受页面 30 分钟冷却吞并、各组 `collected_at` 审计时间保持独立，以及刷新
`monitor.html` 时仍保留原始 AIR/Production/All 展示范围。

setup/upload 的监控清单合同还要求部署包继续排除运行态 CSV 链接，而管理服务器正式 load
必须在 fresh HTTP root 中重建三条固定别名：`ethernet/monitor/eth.csv -> ../eth.csv`、
`infiniband/monitor/ib.csv -> ../ib.csv` 和 `nvlink/monitor/nvsw.csv -> ../nvsw.csv`。
三条别名必须纳入 setup 的冲突检查、整批回滚和 manifest，并最终解析到当前项目唯一的
`02-devices_config.csv`。采集器的管理公钥按 owner 2026-11-04（R-016 §5.2）只读本网络的
`<类型>/publickey/mgmt-server.pub`（setup 经 `DAY0-Prepare/activate-project` 建的逐把公钥链接），不从
inventory 链推导项目目录（inventory 可以是指向项目外的用户链接），不得在 monitor 目录复制公钥或用环境
变量绕过活动项目身份。三个发布入口按自身 lexical area 精确绑定：Ethernet 读 `ethernet/publickey`、
InfiniBand 读 `infiniband/publickey`、NVLink 读 `nvlink/publickey`；同目录存在指向其他项目的异类
inventory 也不改变所读的公钥。`MGMT_PUBKEY_FILE` 环境值不受信。

手工 ZTP 契约覆盖具体 hostname/多个通配符的展开与去重、类型和环境边界、任一未匹配即
整次拒绝、GUI `preview → diff → confirm` 两阶段协议、精确 `operation_id`/`trigger_id`、
服务端发布/配置指纹复检、CGI 固定请求、worker 固定 argv、逐设备按钮准确携带 hostname，
以及 Cumulus 零参数固定 URL helper 与最小 sudoers 权限。还覆盖触发前轮次基线、旧轮 100%
不得完成、新轮执行中、仅新轮 100%/complete success 才结束、每设备独立状态、不同设备并发
排队和同设备去重；同时验证自动/Web/CLI 共用单调 `ztp_round`、独立 `trigger_source`、CLI
operation 发现、DHCP 预期下一轮、Bootstrap 后逐栏重置、失败不增轮次且完成时间不复用、
跨刷新待执行状态、上一轮 success index 不得显示为本轮成功，以及客户端时区转换入口。
`preview_ready` 与 future 完成之间到达的 confirm 必须留在 durable queue，不能静默丢弃；
Production host-key mismatch 默认 fail closed，只有单台完整 hostname 的交互 CLI 显式
`--refresh-host-key` 才允许替换，AIR 公钥模式兼容 rebuild，GUI/密码隐式刷新均禁止。
`trigger`、Cumulus factory reset、NVOS ZTP force 与 `renew` recovery intent 分别验证；测试必须
确认 renew 不会写 ISC lease，服务端 lease release 也不会被当成客户端已重新 DHCP 的证据。
配置同步另以 `--replace-config` 与原 ZTP 操作互斥：只读 preview 后才允许完整
`nv config replace`/apply/save；eth0、ssh-server、全部 AAA 用户使用当前运行态与 latest 比较，
不可观测 password hash 则必须使用 trusted full-replace prior。patch receipt、缺失 AAA、prior 解析
失败、运行态/确认后指纹漂移均按独立原因 fail closed；ACL 明确不受该门禁保护。CGI、worker、页面
按钮/状态列与 JS 状态名由同一 workflow 对账，未绑定身份按钮可见但 disabled，并发上限仍为 8。
测试不会连接或触发真实交换机。

`test_config_sync_authority.py` 的独立 v1 正例/边界覆盖本地严格递增整数代次、
闭合 schema、owner/mode/no-follow、受控暂存、file/directory fsync、部分回放与持久 HOLD。
配置同步 result v1 另有闭合的 23 个成功字段或 16 个失败字段；失败不携带成功证明。
受管 writer 在 finish 前验证版本、类型、执行窗口、身份和诊断上界，worker 读取时同样校验。
其独立最大 canonical 正例为 14331 B（1024 个最长 JSON 转义的诊断码点及最大合法身份），
固定读取预算 16384 B；退化到正例长度减一须拒绝。超过原始文件预算的空白填充也拒绝并
保留原字节，不以解析后的小对象掩盖超限；未知成员或无版本旧配置回执不能晋升。
这条 schema 不改变 ZTP/reset 旧收据的读取合同，也不关闭 F02 其他消费端工作。
manual writer 的 result/summary 发布同样校验暂存 FD 与命名对象的完整身份；同步期间的
链接、文件和权限置换不能被 rename 为本写者成功，外来最终像不能被回退覆盖。
目录同步失败恢复仍属于本写者的旧像及原权限，新增父目录的目录项也逐级 fsync。
manual/worker 在发布前拒绝非当前 EUID 或 group/other 可写的旧像及最终父目录，
不能靠 chown/chmod 把不安全旧证据修补为成功；暂存同步后重验父目录权限。
worker 的调用参数也不得请求 group/other 可写的新状态，拒绝时旧字节、inode 和权限保留。
真实 writer 的 result stage 被置换时，本地 journal 保持 pending/veto，不铸造成功。
`test_config_sync_authority_workflow.py` 执行真实 manual writer → journal/receipt：
同会话身份和 live digest 只绑定自身代次；下一轮失败先撤销旧成功，preview 不改代次，
最终目录同步期间的 journal/witness rebind 拒绝并保留外来对象。真实 worker 读取本代回执
还须拒绝重复 JSON 成员、非当前 EUID、group/other 可写和 held read 后的路径/元数据替换，
不得截断或清除拒绝证据。三份见证共享恢复域，
消费回执之前还要完整校验 summary 全部 targets/results：未知主机、缺少或重复主机、
casefold 冲突、非对象成员和完成结果集合不闭合均拒绝，不能只检查所选主机然后忽略其余错误。
worker 的身份观察必须位于同一命令的开始与完成时间闭区间内，三者均须有时区；
配置同步完成后的 hostname、所选 endpoint 的 MAC 与 live NVUE 文本由同一次 BatchMode
SSH 读取；独立的旧身份探针不能给后一次仅含 YAML 的连接授权。真实 writer → journal
拒绝缺失同连接身份或 MAC 已变化的 live-state，并撤销上一代成功；私有 shell 夹具验证
身份读取和 `nv config show` 的物理顺序及非零退出，未连接真实交换机。
结束时间缺失、倒序、无时区或身份观察晚于结束均不能晋升。真实 CLI 结果到后台导入
保留原 `finished_at`，不能用后台更新时间伪造该执行窗口的结束边界。
worker 的配置同步接纳还须绑定当前本地 success/veto、严格整数 generation、来源命名空间及
自身回执摘要；summary 和目标 generation 必须一致。读取所有回执和 summary 后再次核对
当前代次，读取期间发生撤销或下一代 pending 时不能返回旧成功。缺失本地历史不由读者补造，
拒绝时原始回执字节保留；真实 manual writer → worker workflow 覆盖这些边界。
CLI 配置同步导入同样使用 held/no-follow summary 和本地代次，不用 reporter 墙钟在旧成功与
新 pending/成功之间择优。缺失、摘要不符或多份冲突观察不能绕过回执接纳；导入结束再复核
本地代次。配置同步的 generation/命名空间必须有严格类型及有限整数边界，不能混入旧 ZTP
操作。旧 ZTP/reset 的时间排序不因这条配置同步合同改变。
成功 worker 状态保存其自身回执的同会话证明、摘要与代次；每轮重新检查当前回执。
丢失、撤销或已变更的证明使旧成功持久转为 failed/authority_revoked，同一代旧文件恢复不能
撤销该否决。只有真正更高且同命名空间的代次才能覆盖该操作的否决；新代次不被旧状态的
未来墙钟挡住。配置同步失败不能借旧九阶段 ZTP 报告被修正为成功。真实轮询 workflow
覆盖这些边界。worker 状态通过 held inode 校验、file fsync、原子替换和目录 fsync 发布；
文件同步后的 symlink/hardlink/普通文件/权限替换，以及最终目录同步期间的外来状态替换
均拒绝并保留外来对象。目录同步失败只能回退自身仍未变更的发布像，恢复原字节和权限，
首次创建则撤掉自身新像；真实 writer → worker 轮询故障注入不能留下成功状态。
这些本地 I/O 注入不证明真实断电耐久性，现场卡仍 NOT RUN。
当旧状态仍绑定当前精确代次时，worker 的撤销还更新本地 generation journal；随后恢复旧
worker 状态和旧回执不能复活成功。观察者使用持锁 compare-and-revoke，完整版本化预期
须与锁内当前像一致，不能把读取之后并发启动的新 pending/成功代次一起撤销。
不宣称抵御全部镜像或整卷回滚。worker/九阶段监控消费端尚未完成接入，F02 整体仍 OPEN；
真机持久化卡 `TC-REAL-F02-LOCAL-GENERATION-001` 仍 NOT RUN。

九阶段 collector 现在在原 BatchMode SSH 中读取 live NVUE，独立的版本 1 frame 保留
原始文本（含尾部换行）和摘要；缺失、重复、截断、NVUE 非零退出或另一失败连接的
输出不能提供正向摘要。固定合法正例为 8 MiB，退化预算及超限均拒绝且不截断。
私有 fake SSH 运行完整真实 remote script，未连接设备；与真实 manual observer 的
shell workflow 核对同一 live 文本。此字段只是传输观察，不是持久配置成功收据，
也不是 generation 权威；九阶段晋升与当前本地代次的接入仍须完成，不能据此关闭 F02。

同一次实际 BatchMode remote script 还调用固定 `sudo -n --
/usr/local/sbin/http-manual-ztp-applied-config`，用唯一闭合状态 frame 收集 bootstrap
来源凭据。与 manual reader 共用无 I/O 的 V1 decoder：校验闭合字段、来源/模式、
设备 eth0 身份与原始 YAML 摘要；缺失、HOLD、拒绝、歧义、截断和前一次失败连接均不能
提供来源 YAML。完整协议响应独立固定 8 MiB 正例可接受，退化界和超限拒绝且不截断。
清单及来源 MAC 只接受 12 位十六进制或六组冒号格式；额外字符、重复分隔符、空白
不能通过删字符“修复”为本设备身份，manual 与 monitor reader 均按同一合同拒绝。
私有真实 helper → 完整 collector remote shell → 共同 decoder workflow 验证两次单连接
及 HOLD 原像保留，未连接真机或执行 sudo。这只是来源诊断，不铸造/复用本地代次，不将
旧 applied_at 或 YAML 等同当前 live state，也不授权九阶段完成；bootstrap generation
与本地代次的因果消费接入仍未完成，F02 整体 OPEN。

analyzer 现在以本次连接的 BatchMode、live 摘要和 inventory 主接口身份重新验证
bootstrap 来源响应，向报告写入闭合的紧凑来源观察，不写原始 YAML 或 generation。
显式来源缺失、畸形、摘要漂移或后续连接失败均否决旧 config_apply/complete 成功；
JSON、HTML 和机器判据保持一致，不降低既有 failed，不阻断独立健康采集。
来源变化属于独立快照状态，保存后不随输入对象变化；此必要条件不等于当前本地代次
或本轮配置应用成功，bootstrap/initial-setup 的代次接入与 F02 整体仍 OPEN。

来源否决不覆盖独立核验的当前 manual-config-sync：只有闭合且严格类型的本地代次
成功投影，与本次自身 BatchMode 身份/live 摘要匹配时，保留 config_apply 成功；
bootstrap 来源缺失仍否决九阶段 complete、HTML 与机器 handoff。缺失、畸形、旧代
或漂移的手工来源不能借此豁免，既有 failed 也不降级。实际 writer → collector →
monitor_once → JSON/HTML 场景在私有项目覆盖该边界，未连接设备，真机仍 NOT RUN。

monitor inventory 逐设备物化并验证 `config_method`，与真实 load 的同一输入结果一致。
重复方法列、显式空值、未知或设备不兼容执行者在监控/范围过滤前拒绝，错误带行号与
主机；合法 server 声明验证后仍不进入 Switch Status，动态 AIR 使用受管默认值。
方法变化属于 snapshot 状态变化，但声明方法本身不证明任何配置已执行或完成。

monitor 的 `configuration_observation` 用严格布尔 BatchMode 标志、唯一身份 frame、
完整 hostname 与选定管理接口 MAC 绑定本次 live 文本重新计算的摘要。采集允许的过渡
hostname 不自动成为配置证明；缺失或失败的新观察清空旧正向观察。真实远端脚本没有
eth1 时的零行空字段仍允许 eth0 证明，重复/多行身份拒绝。此字段只用于诊断，**不是**
持久收据或 generation 权威，不授权九阶段晋升；当前代次接入仍须独立完成。

本地 generation 的只读回执 API 持同一 authority 锁核验 run/hostname/result.json，
不按 report 时间选择代次。读取包含 owner/0600/no-follow、闭合 schema、当前 journal
摘要和读取后文件/父目录复核；旧代返回不可用，矛盾或不安全原像报错并保留，读取不会
建立新 history。独立 16384 B 合法原始 wire 正例、16383 B 退化界及超限保留均有测试。

monitor 在 SSH 采集之前读取本地 manual-config-sync 当前代次；采集后以自己的同会话
身份/live 摘要核对唯一安全当前收据，并再次复核代次。当前匹配只能证明配置同步，
不能借旧九阶段日志恢复本轮 complete/overall/handoff。live 漂移、缺失或不安全/歧义
收据以持锁 compare-and-revoke 撤销精确旧代；并发新代、pending 写者和关闭采集不能
被旧观察改写，既有 failed 阶段也不能降级成 warning。真实 `monitor_once → report.json`
workflow 覆盖匹配、漂移与采集中换代，另外覆盖读取后换代与撤销边界的并发写者。
此接入仅覆盖 manual-config-sync；bootstrap/initial-setup 当前轮权威及非 ZTP 健康
分类仍须单独完成，F02 整体仍 OPEN，真实环境卡仍 NOT RUN。

monitor 的 DHCP 模式来自已核验的当前 parent release/global 绑定（legacy v1 仅 enabled），
不能按旧 DHCP manifest 或租约存在推断。disabled 周期不读/哈希租约、不采集 DHCP 日志、
不创建本地 DHCP 归属或查询该服务状态；静态 SSH 与独立 Apache 证据继续，report 明示
disabled。真实 load 发布 → monitor_once workflow 保留 enabled 正向 DHCPACK，并证明
disabled 在旧日志/租约存在及完全缺失时均无需读取，也不改写原始来源文件。
离线入口只在当前 parent release/global 通过同一完整身份校验后免除 disabled 的
DHCP log/lease 参数和文件检查；enabled 或没有 mode 权威的旧诊断入口仍要求显式文件。
损坏/悬空 release 不得回退，入口后 release 改变须在 inventory/DHCP 读取前拒绝。
Apache/AIR、single-link 文件、独立输出及 no-SSH/no-watch/no-HTML/no-handoff 限制不放宽。

健康分类另有真实 `sw-info.sh → generate-monitor-html.py` workflow：在私有目录运行
完整采集脚本，仅设备/系统命令为独立夹具。ETH/IB/NVL 各覆盖 OK、Not OK 和缺证据，
一轮即得到对应健康/异常/未知页面分类；没有 ZTP 或配置收据仍可分类，但当前九阶段
保持 pending，不产生配置历史，也不放行 HTML/机器 handoff。临时文件和锁须完全清理。

九阶段历史不能把已有但不可读、非对象、非列表或重复大小写主机成员的快照当作空历史。
`test_ztp_group_handoff.py` 独立验证负向历史权威跨轮保持及 JSON/CSV/Markdown 诊断；
`test_ztp_group_handoff_display.py` 串联真实监控快照写入、下一轮读取与真实 HTML 判据，
证明历史损坏不能恢复“完成”。四个身份/晋升/轮次否决字段存在时必须是严格 boolean false；
0、空字符串、null、数组和对象均不等价于没有否决，页面与机器交接遵守相同合同。
`finalize_device` 的 overall success 同样受当前九阶段交接判据限制：第二轮缺失、无效、
无时区或过期阶段时间不能仅凭复制的 success_index 宣称成功。真实快照/CSV/Markdown
须保留 CURRENT_NINE_STAGE_PROOF_INCOMPLETE 诊断；新鲜可比证据可以消除此派生诊断，
但不得改写旧快照。配置、代际权威本身没有因此新建或放宽。
机器/HTML 完成资格只接受当前受支持的 ETH/ETH_SPX/SPX/AIR/IB/NVL 类型；server/UFM、
未知或空类型即使持有声称九阶段全部成功的旧快照，也不得取得 Switch/host 完成。
真实报告写入 → HTML/机器判据正反例不改变 server/UFM 的独立部署合同。
当前轮 no-SSH/未获采集资格的设备也须在历史阶段复制前写入明确的未采集观察，
不能因没有 analyzer 调用而借缺字段的旧快照恢复总体或 HTML/机器完成。
真实 load → disabled 离线监控 → 持久 JSON → HTML workflow 覆盖有/无旧九阶段成功历史；
旧快照仍原样保留，未采集不新建配置收据或本地 generation，也不撤销另一个写者。
当前 analyzer 显式给出的 configuration_observation 必须通过共同的只读否决检查：
闭合 v1 schema、严格 True 的 BatchMode 身份、当前 inventory 主机与所选接口/IP/MAC、
合法同会话 live digest 及空否决原因。显式缺失成员、畸形或失败观察不能被旧九阶段
成功记录掩盖；真实 analyzer → report → HTML/机器 workflow 保留此负向证据。
显式 candidate_identity 必须为映射；false、null、0、空字符串或数组不是缺省主接口身份。
独立 direct 与实际 analyzer → report → HTML/机器 workflow 保留这些负例和合法空映射正例。
旧快照不含该字段仍保留原九阶段合同；不因此获得新观察、应用收据或 generation，
bootstrap/initial-setup 本地来源代次接入仍 OPEN。
这些本地证据不证明真实采集器已执行，也不关闭 F02 的配置同步消费端剩余工作。

SSH 身份负例夹具执行真实生成的 askpass Python body 时绑定当前测试解释器，
并以污染 PATH 的独立负例核验，不依赖 `/usr/bin/env` 选择其他 Python；原 2 秒限制与
FIFO rebind 的原断言保持。其他 askpass 用例继续覆盖直接 executable/shebang 路径。
这不是生产 SSH 超时合同的变更，也不证明其他启动/banner/清理超时的根因已闭合。
进程 I/O/deadline 的受控 fake SSH 夹具显式使用指定的 shell/Python；仍运行真实子进程，
保留原 SSH 参数、new session、FD 白名单、输出上限、子孙清理断言及 0.1/1/2/5 秒期限。
真实 stock OpenSSH 的参数与路径不被该夹具适配器改写；loopback 失败保留 daemon trace，
不把 banner 超时当作 host-key 拒绝或隐式重试通过。

`test_ztp_applied_receipt.py` 覆盖 bootstrap 的 root-owned `/run` 独立工作区、原子
applied-receipt publication HOLD：受控负向 guard 须在数据/收据 rename 前刷盘，且真实
Cumulus/IB/NVL 配置以及 SN/VX 镜像升级分支须在首次 NVUE/安装/重启前撤销旧成功。
只读 helper 拒绝任何 guard 占位并在输出前复核；末次目录 fsync 或 guard 清理失败保留 HOLD。
实际 bootstrap→helper→manual/monitor workflow 证明早期 staging 或晚期持久化失败不能借同字节
旧成功晋升，外来 HOLD 不得自动采用或删除。monitor 按物理日志顺序保留未清除 HOLD 的
负向否决，旧 saved 日志、未知状态或不安全来源不能清除后来的 HOLD。无诊断否决不是
同会话 BatchMode/live digest 或设备 generation 的正向证明，F02 整体仍 OPEN；真实升级未执行。
该模块也覆盖 `latest-log` 指针，以及在该指针成功发布后非致命创建的 `ztp-last-run.log` 固定名硬链接；测试验证
同 device/inode、0644、实时追加、下次运行原子替换、旧时间戳日志保留、不安全目标原样保留和失败
只清理私有暂存目录。真实 `11-load.py` 渲染 workflow 另证明 `_oob`/`_oobofoob` 只继承唯一模板源，
不会生成第二套固定名逻辑。该套件还覆盖未来 mtime 旧日志反例、apply/save receipt、原始 YAML
字节/hash、失败后默认回退和固定只读 helper。`test_manual_applied_config.py` 覆盖手工操作始终把 selector-normalized
的当前 `nv config show` 与 current latest 比较，包括 breakout `swp1s0-3`/组合 selector；receipt
只用于审计和 preview/confirm TOCTOU 指纹，可信 receipt 也不能掩盖后续运行态漂移。该套件还
覆盖 `system.aaa.user.<用户名>.hashed-password` 在 show 中缺失/显示 `*` 时不产生假 diff，
同时验证其他同名路径、其他配置漂移及完整发布哈希仍严格生效。
`test_bootstrap_config_fetch_contract.py` 与真实 `11-load.py` 渲染 workflow 约束两份 Cumulus
bootstrap 的专属 MAC YAML 获取：固定为 5 次重试、3 秒间隔、5 秒连接超时、120 秒单次总时限，
只重试连接失败和 5xx。明确 404 才允许使用 default 并标记 degraded/source_kind=default；
401/403、空 200、连接或 5xx 耗尽必须终止，且不能产生 NV 配置写入、成功回执、last-success
或 authorized_keys。
`test_ztp_http_identity_binding.py` 覆盖 OOB Leaf 通过前面板 transit
端口取得 DHCP、再用 eth0 MAC 下载专属 YAML 时的 canonical 身份归属；404、歧义 MAC 和匿名
别名不能冒充受管设备；已有 eth0 IP 时禁止 transit 回退，eth0 IP 为空时只有 canonical eth0
MAC 与实际 DHCP holder 接口 MAC 都唯一匹配，才允许用黄色 transit IP 临时采集。主契约测试
还验证 reset 日志中途改变时区时以 log mtime/boot ID 和实际
marker 晋级阶段、macOS 空管理-key 占位仍保留固定下载 URL，以及重启窗口的瞬态 SSH failure
不会提前终止同一操作。

`test_diagnostic_bundle.py` 覆盖只读支持包的独立安全边界：结构化配置必须递归脱敏，坏
YAML/JSON 只能写 omission metadata；命令使用固定 argv、净化环境、超时和输出上限；输出不能
位于 DocumentRoot、软链接或不安全目录；tar 只能含单一安全顶层和普通文件。测试还验证历史
项目不得执行 live SSH但仍生成 partial 包、运行态项目只能从固定 inventory link 识别、远端
hostname/MAC 任一不符时不保存设备状态/配置，以及诊断脚本确实进入 tools upload/sync 部署合同。
新版诊断还必须按严格 `latest-log` pointer 选择设备日志；pointer 非法只记录错误，不回退 mtime。

`test_deployment_writer_lock.py` 覆盖 sync 与 `tar-for-upload --deploy` 从第一次远端写入到最终
marker promotion 全程共用 `.deployment.lock`，失败保留 marker，dry-run/普通上传不取锁；
只上传后的 `--deploy-uploaded <ARCHIVE>` 必须复用同一份本地/远端 SHA-256 已验证归档，不能
重新打包或传输，并继续使用归档内 source manifest 绑定的 guard；
同步结束必须按 runtime 提示恢复入口：Native 重新 load；Docker 写入先 stop 并标记
rebuild-required，随后重新 deploy，避免 resident worker 继续执行旧代码或旧镜像。

`test_deploy_upload_archive.py` 覆盖可信中转后的服务器本地安装入口：installer/archive 的
root owner、single-link、NOFOLLOW 与稳定读取，安全 tar member、唯一项目、source manifest 和
embedded guard 哈希绑定，`--verify-only` 零 live 写入，以及 Native/Docker 后续提示。归档内
相对软链接只允许规范解析到同一归档中已验证的普通文件或目录（包括 P2P 的
`lldp-analyze-tool` 目录入口），逃逸、缺失、循环和特殊文件仍拒绝；source manifest 可精确绑定
设计上的 0 字节普通占位，但 installer、guard 和 manifest 权威文件本身必须非空。真实临时
workflow 会执行归档内 guard，但不接触 SSH、Docker、NIC 或宿主服务。成员校验不得把 8 GiB
全局安全上限当成单次内存申请：小型权威文件只按声明大小读取，manifest payload 使用有界分块
SHA-256，因此包含多 GiB switch image 的合法归档也不会要求把整个成员载入内存；内存分配异常
必须转成明确的 installer fail-closed 错误，不能泄漏裸 `MemoryError` traceback。

`test_apache_publication_boundary.py` 覆盖 infra 托管的 Apache 静态发布边界：项目输入、
DHCP/manifest、运行状态、日志和源码必须拒绝静态读取，bootstrap、公钥、
`latest_yaml`、镜像和 APT 仓库仍可访问；自定义 `ztp_url_prefix` 不得绕过规则，
load 在启动 Apache 前还必须核对 infra 签发策略的精确 SHA-256。根 README 汇编测试
同时自动发现非项目输出目录中的源 README，防止新模块文档未被嵌入。

`test_all_script_entrypoints.py` 对源树中的每一个 Python、CGI 和 Shell 脚本做分类及语法检查，
并执行所有 argparse 入口、明确列出的手写 Python 入口和操作员 Shell 入口的只读 `--help`；
两份运行时 bootstrap 还必须与唯一模板逐字一致（仅允许声明的运行参数不同）。
`test_ztp_release_core_review.py` 对 ZTP/release 核心逐模块检查模板渲染、authorized_keys 原子去重、
过期动态 AIR lease、CSV/hostname/path 注入、manual deployment lock、归档/latest 路径逃逸和
P2P 资源上限。`test_monitor_stack_review.py` 覆盖 monitor/collector/CGI/worker/IB-NVL 工具的
身份、队列、并发、原子发布、时间同步独立性与高延迟不确定度门禁、密码来源和危险升级确认门禁。
`test_ops_deployment_review.py` 覆盖 setup/load/unsetup/unload、upload/sync/download/import 和
infra 的共享 deployment lock 安全继承、归档边界、私有权限、事务回滚及输入一致性。

`test_docker_destructive_confirmation.py` 与
`test_docker_destructive_confirmation_workflow.py` 约束 Docker `unload/down` 的破坏性确认边界：
项目、scope、immutable container ID 以及精确删除/保留范围必须在提示或 `--yes` 触发的首个写入前
完整打印；交互只接受逐字节小写 `yes`，EOF、大小写或空格变体均零写入取消。`down` 把提示时捕获的
container ID 传入 hostlock，并在同一 deployment lock 内再次核对；确认期间 A 被替换为 B 或消失时，
不得 stop/rm 新容器，也不得清除 activation。Native `13-unload.py` 使用同一 literal-confirmation 语义，
而容器内部 `hostctl unload` 仍只在外层确认完成后精确传递一次 `--yes`。

`test_monitor_writer_quiesce.py` 与 `test_monitor_writer_quiesce_workflow.py` 从 Monitor 每轮实际
读取的四项 authority（`current-release.json`、项目 `01-global.yaml`、项目
`02-devices_config.csv`、active `p2p-air.json`）反向发现受支持 writer。Native setup、unsetup、
load、unload、DHCP/P2P generator、密码更新、feedback writeback 和 deployment prewrite guard
必须在共享 deployment lock 内、首次相关写入前停止并确认同项目 detached Monitor 已退出；load
子流程复用继承 lock/quiesce，不得重复停止。`import-from-download.py` 只允许 merge-new 且不得覆盖
任一既有 authority，因此是精确豁免而非通用写入豁免。测试以真实多脚本 workflow、失败零写入、
反向 sink/caller 闭包和写入顺序 hostile mutation 共同约束该集合。
其中 Native load→generation report 与 feedback→runtime stop 的源码绑定检查仅证明各自列出的
单一路径：外层精确 AST 摘要遇源码变化即撤销证明，独立结构层的改写负控另行验证导入、停机次序
与目标。它们不构成 H 的完整固定点盘点或真实服务停机证明；H 验收仍按 D-59 的现行合同及
`TC-REAL-MONITOR-WRITER-QUIESCE-001` 的 NOT RUN 状态分别判断。
补入的 `test_imported_mapping_argparse_real_writers_still_require_governed_literals`
独立检查生产 setup 的导入映射到软链接、feedback 的真实 argparse 构造绑定，以及受管目标传入
未知/改绑导入函数时的拒绝；正反例均由测试固定。这是缺失验收方法的有界替代检查，**不是**
历史私有 304-test H oracle 的逐字节恢复，也不将该方法或当前模块的绿色结果升格为 H 完成。
未解析导入门禁只覆盖实际传入受管目标的调用；对完整导入/返回形状/运行时输入不作全面证明。

`test_ztp_monitor_watch_resilience.py` 与 `test_ztp_monitor_watch_runtime_workflow.py` 约束持续
Monitor 的故障恢复合同。只有明确命名的 runtime transport 与报告发布边界属于可重试故障；每次
失败必须先原子刷新 unhealthy sidecar，再用最后一次成功报告重建带告警的 `monitor.html`，不得
改写 `latest` 或报告。第五次连续失败、输入身份漂移和边界外异常均永久退出；成功轮次重置预算。
同一进程固定 project/scope、setup manifest、active inventory、current release，以及 Monitor
实际读取的四项 authority 字节身份，任何同路径替换都在下一轮工作前拒绝。重复日志抑制与摘要
周期 `max(300, 10 * max(watch, 5))` 仅存在于当前进程内，重启不会继承抑制状态。Native load、
Docker activation 与 Monitor cleanup 还必须通过持久 sibling `.ztp-monitor.pid.lock` 串行化 PID
发布/清理；该锁只保护参与协议的受支持 writer/remover，不声称阻止可绕过锁的并发 root。

`test_full_flow_integration.py` 使用真实 ISC structured event、普通 DORA 和 Apache access-log 格式
串起跨模块状态机：OOB Leaf 的前面板 transit lease 只有在当前 lease epoch 内出现精确
`GET 200` 专属 eth0-MAC YAML 时才归属 canonical 身份，transit IP 永不成为 SSH 地址；真正
未知平台即使取得 lease、甚至伪造相同 HTTP 请求，也不能获得受管身份或触发 SSH 采集。

`test_upload_package_contract.py` 覆盖 upload 的项目消费清单和 P2P XLSX 清理：包中只允许三份
固定配置、当前选中 P2P、公钥和镜像；其他规划工作簿、项目说明及 setup 管理的 `p2p.xlsx`
链接必须排除。选中 P2P 只在临时副本中删除 `xl/media`、图片 relationship 和对应 drawing
anchor，非图片 drawing 保留；测试同时验证源 XLSX SHA-256 不变、归档内工作簿仍是有效 ZIP。

`test_ztp_service_runtime.py` 覆盖 Ubuntu host-network 容器的动态 DHCP 监听边界：监听逻辑接口
由 subnet CSV 和同一份 `ip -j` 快照按精确地址、前缀和 ifindex 推导，数量为 0..N，relay
网段不会平白增加 NIC，allowlist 只收窄候选而不能扩大监听；同一 ifindex 的任一 secondary IP
命中多个 `shared_network` 时必须在服务变更前失败。DHCPD 始终使用显式 argv，空接口列表和
option-like 名称均被拒绝。容器明确选择 Supervisor 后端，不能调用 systemd/journald；load、
monitor、unload 与容器入口必须共用同一 runtime 模块。真实 DORA、host-network 抓包和容器重建
验收登记在 `TC-REAL-DOCKER-ZTP-001`。

`test_ztp_container_runtime.py` 把 Docker 发布选择贯穿到真实 load parser：
`HTTP_ZTP_SCOPE`、`HTTP_ZTP_SWITCH_SCOPE`、`HTTP_ZTP_MINI` 先由 wrapper/Compose 规范化，再由
`hostctl.py` 转成 `11-load.py --deployment-scope/--switch/--mini`。AIR 默认 Ethernet，mini 只允许
AIR + Ethernet；Production 默认全部平台，也可显式只选 eth/ib/nvl。parent release、runtime
plan、activation marker 和 health-check 必须精确绑定同一选择，旧范围的 release 或运行中容器
不能被复用。workflow 使用真实 `container.env.example`、Settings、hostctl argv 与真实
`11-load.py` parser 串联验证，而不是复制参数解释逻辑。

`test_ztp_release_core_review.py` 与 `test_load_release_transaction.py` 共同锁定 AIR mini 的项目策略
authority：`03-air-topology-policy.json` 必须提供严格 `mini_sampling`，未知角色动作只能显式为
`keep|exclude|error`；`anchors` 只在需要 anchor 选择时显式声明，也可省略或为空列表。角色/anchor
歧义、非法 regex、重复键、symlink、越界和超限输入均失败关闭。
direct 测试验证异构角色抽样、04 显式选择优先级及逐设备原因；真实 11-load→拓扑生成 workflow
验证旧 canonical 可由已校验客户源刷新，而策略/客户源漂移不会留下部分输出，也不会在 policy
缺失时先计算 release basis。parent release 必须同时绑定 policy 与最终 04 的 SHA-256。

`test_mini_target_producer_workflow.py`、`test_ztp_group_handoff_display.py` 的
`CommittedMiniInventoryReaderWorkflowTests` 与 `test_project_contracts.py` 的
`SelectedMiniInventoryContractTests` 共同锁定 AIR mini 的监控读者：`12-ztp-monitor.py` 与
`monitor/generate-monitor-html.py` 只经 `tools/project_contract.py::release_inventory_for_csv`
读取当前已提交 parent 绑定的 source/派生 CSV，AIR 目标取 parent 清单（含拓扑 baseline），
被 mini 排除的 AIR 不进入报告、ZTP 进度、Switch 列表和完整页面。只对声明了派生 CSV 的 mini
parent 严格绑定：其 parent、selector、派生或源 CSV 存在但损坏、漂移或与逻辑项目不一致时读者直接
报错，不回落为全量 CSV；普通已提交项目（无派生 CSV）照旧读当前 CSV，load 后改 CSV 也不报漂移；Monitor 在
发布 latest 前复核，晚漂移只留下 HOLD 报告和旧 latest，HTML 只采用 `published` 且 authority
与当前一致的 AIR 报告。DHCP 启用时，只有当前拓扑唯一 eth0 MAC 的 Cumulus 运行时身份算
额外目标，未知身份只进“运行时身份诊断（不计入主 ZTP 进度）”。workflow 用真实 `11-load.py`
提交 parent、真实 Monitor 与真实完整页面；本机不覆盖真实 AIR 与现场 mini 生成链。

同一 Docker 合同把“宿主发行版”与“容器发行版”分开验证：宿主只接受 Ubuntu 22.04 或
24.04 的 `amd64`/`arm64` 本机 rootful Docker，其他发行版或版本在任何 Docker mutation 前
fail closed；Dockerfile、image label、preloaded verifier 和容器内 `/etc/os-release` 始终固定
Ubuntu 24.04。测试不得为了支持 22.04 宿主而把容器 base image、镜像身份或容器运行态降级。

同一模块还覆盖管理服务器的动态网络恢复：没有 source write 时，Service IP 从一个合格接口移动
到另一个合格接口后，真实 runtime planner 必须选择新的接口名、ifindex 和 fingerprint；
`hostctl.transactional_reload_network()` 必须在共享锁内先核对既有 image/source、release、DHCP、
runtime plan 与 committed activation，只允许 listener identity 和观察摘要变化，再撤销 authority、
停止旧服务、发布新 plan/precommit、由 Supervisor 收敛并完成两阶段 health，最后提交 activation。
该事务不得运行 `11-load.py`、重置 worker control、清除 rebuild/quarantine 或改写项目生成制品；
NOOP 不得停止服务，失败则撤销 authority 并让五个业务服务保持停止。宿主 systemd 或直接
`supervisorctl restart dhcpd` 不能替代该事务。

`test_ztp_container_runtime.py` 还独立验证 activation 的双快照稳定性 projection：只允许 Linux
bridge 精确路径 `linkinfo.info_data.gc_timer` 的有限非负数值变化，以及 DHCP 地址
`valid_life_time`/`preferred_life_time` 在 Linux uint32 有限范围 `1..4294967294` 内保持或自然
递减。`0`、字符串 `forever` 与数值 forever sentinel `4294967295` 均不归一化，跨类别变化、
增长和超界值必须 fail closed。第一次原始完整 link/address 快照继续交给 planner 并保留诊断
hash；projection 不得原地修改输入。ifindex/name、MAC、flags、operstate、link type/kind/parent、
VLAN ID、地址/prefix/scope、tentative/dadfailed/deprecated 仍严格比较；全表 IPv4 route 也必须
连续采集两次并逐字段保持不变，非规范 timer/lifetime 及非对象 route 记录必须 fail closed。Ubuntu 24.04
风格的跨脚本场景还证明两个 listener 的 fingerprint 不因上述倒计时漂移，真实拓扑或路由变化则
在发布 runtime plan、Apache listener、activation/precommit 或启动服务前失败。真机复现与证据要求登记在
`TC-REAL-NETWORK-SNAPSHOT-001`。

`run_vm_validation.py` 是 upload/load 完成后的 Ubuntu 24.04 管理 VM 只读验收器。它核对
parent/child release 与输入/制品 hash、DHCP shared-network 到 vNIC 的唯一映射、服务、worker、
AIR scope 和 mini 清单绑定，但不会运行 load、更新密码、重启服务或修改项目。`test_cases/`
不进入生产 upload/sync 包，须按 `TC-REAL-VM-ZTP-001` 单独复制到 VM，并把 JSON 报告带回审核。

原生 systemd 的完整验收使用 `--full-systemd --worker-scope prod|air`。完整模式在上述检查之外，
还会只读编译部署树中的 Python/CGI、对 Shell 执行 `bash -n`，核对 systemd enable/MainPID、
DHCP `INTERFACESv4` 策略（空值代表自动发现；显式值须与实际 cmdline 一致）、Apache 发布边界、
已安装控制 CGI、worker 状态与最新报告，
并主动 GET bootstrap、ztp.json、SSH 公钥、monitor.html 和 parent-bound MAC YAML，HEAD 已发布镜像，
同时证明内部路径返回 403、三个控制 CGI 返回存活 JSON。它不会修改项目、NIC、Netplan、服务或
配置，但主动 HTTP 请求会正常写入 Apache access log。`--expect-mini` 只用于确实生成 mini AIR
清单的项目，不能为了“全量”盲目添加。

直接 unittest discovery 只用于开发定位，不更新批准哈希，也不替代上面的发布门禁：

`test_collection_cycle_contract.py`、`test_collection_cycle_worker_contract.py`、
`test_collection_cycle_persistence.py` 与 `test_collection_cycle_handoff_workflow.py`
共同约束 Switch collection cycle：纯层固定 scope/slot/identity/result；worker 对每个 slot 只产生一个
终态 wrapper；只有持有 allowed collection gate 的 store 才能分配 sequence，并用私有 0700/0600、
write-ahead witness 与不可覆盖 start/launch/completion 记录持久化。真实 collector 由专用 coordinator
子进程运行，identity 只经匿名 context FD 进入，result 经匿名 FD 返回；父进程在放行子进程前先发布
精确 PID/boot/start launch，验证完整 result 后先发布 completion，再允许 cooldown/UI success。
busy/cooldown/取消和直接 internal-mode 调用不分配 sequence；SIGKILL 工作流必须先对 live binding HOLD，
随后只在确认 dead 后写入 `cycle_crashed` 并分配下一 sequence。现有 v1 collector 可以操作成功，但其
cycle 始终 nonqualifying；v2 artifact authority 属后续独立 emitter 批次，不能由本组测试伪造。
真机/AIR/Production 边界登记于 `TC-REAL-COLLECTION-CYCLE-001`。

采集交接 workflow 的私有 bash 夹具用匿名可定位 FD 保留完整 context 字节，再启动真实 cron，
不在读者启动前同步填充有容量上限的管道。独立 direct 校验 2 MiB 合法 JSON 的完整字节数与
SHA-256，真实跨脚本案例校验同样大但字段不变的 context 仍保持原 cycle/slot 身份并取得
qualifying；原 10 秒 slot、30 秒 workflow 和所有篡改拒绝断言保持不变。该夹具缺陷由新案例
独立复现；不能据此宣称此前小 context 的全量超时已定位，也不能用局部 PASS 代替 full proof。

```bash
PYTHONPYCACHEPREFIX=/tmp/http-test-pyc python3 -m unittest discover -s test_cases -t . -p 'test_*.py' -v
```

该测试套件只做快速契约检查。发布前还应执行 Python/Bash 语法检查、setup/load dry-run、
临时目录生成/发布流程，以及 `ubuntu:24.04` 容器中的 infra setup/teardown。

### P 阶段正式证明的 Python 依赖 capsule

P 阶段在绑定的 macOS CPython 3.9 环境中，把独立审定的依赖文件构造成确定性 USTAR archive。父进程在关闭唯一写 descriptor 后，以 `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` 重新打开并立即 unlink；正式流程只复用这个 anonymous read-only inode。每个顶层需要第三方依赖的 Python child 都从它重新安全解包到独立 `0700` snapshot，逐项核对固定清单、SHA-256、模式、Mach-O/ABI 和包版本，再经固定 `/usr/bin/sandbox-exec` profile 启动 `-I -S` Python。该顶层 child 创建的普通 Python 后代仍在同一 sandbox 中运行，并使用经逐级验证的 exact-layout `PYTHONHOME` 与 exact-empty `site-packages`；它们的 `PYTHONPATH` 精确包含 snapshot、绑定的标准库和 `lib-dynload` 三项，从而阻断 ambient、user 或 system site-packages 的意外回退。该 profile 禁止 child 及其后代写入、重命名或建立 snapshot alias；任何 sandbox 不可用、依赖漂移、非法 archive、FD/identity 漂移或清理失败都阻断证明，不能回退到 user/system site-packages。只负责启动正式 FQN 的 orchestration harness 使用绝对路径 CPython `-I -S` 和受信任标准库，不导入第三方依赖、也不套外层 sandbox；它只把同一个 anonymous archive FD 交给正式 full runner。该 runner 作为顶层依赖 child 建立并持有经过认证的 snapshot、exact-layout `PYTHONHOME` 和 archive identity。只有精确批准的 test-runner argv 才能进入 reentrant 模式；每次 reentry 都重新认证这些 held authority，证明嵌套 `sandbox-exec` 精确返回 71 且 snapshot 写入被内核拒绝，然后在既有 sandbox 中用有界 direct child 运行，绝不嵌套 sandbox、重建 archive、回退或清理继承状态。

只有 `-B test_cases/run_related_tests.py --all -v`、`-B test_cases/run_related_tests.py --suite repository-governance -v` 与 `-B test_cases/run_related_tests.py --all --no-approve -v` 三组精确审定的 runner argv 会在进入顶层 child sandbox 前，由父进程在同一个私有 state root 内预启动受管 loopback OpenSSH fixture。父进程使用固定的 `/usr/sbin/sshd`、`/usr/bin/ssh-keygen` 与 `/usr/bin/ssh-keyscan`，以临时 host key 在 `127.0.0.1` ephemeral port 完成真实 KEX，并用持久 held read-only descriptor 绑定 key、config、manifest 与 daemon log identity；每轮另通过 held root dirfd 对 PID file 做短持有 `NOFOLLOW` open、双 `pread`/`fstat` 与精确 `pid\n` 验证。near-miss、hidden probe 与普通 child 均不得触发或继承该 fixture。父进程只向精确三类 child 传递 routing marker，不传 fixture 路径或 descriptor；child 先认证既有的 exact-nine environment protocol 与 archive、snapshot、`PYTHONHOME` exact-seven dependency descriptor，再从 authenticated `snapshot.parent` 派生固定 sibling 路径并以 `NOFOLLOW` held reads 自行验证 fixture，因此不会增加任何传入 FD。顶层 sandbox profile 另以 literal/subpath 规则禁止 child 及其后代写入、重命名或建立指向 fixture subtree 的可写别名。child 返回或抛出任何异常后，父进程都重新核对 held identity 与 payload，并以有界 TERM→KILL process-group 流程回收 daemon、关闭全部 descriptor、删除 fixture；创建、KEX、认证、内核写保护、回收或清理任一步失败都会阻断正式证明。

这项自动化保证覆盖当前证明进程、child/grandchild 以及其可执行的 snapshot 篡改；它明确不承诺抵御另一个已在运行且拥有同一 UID 的独立恶意进程在 archive 建立窗口内抢占 writable FD。正式证明必须在无不受信任同 UID 进程的专用会话中执行；该剩余边界与人工证据登记在 `REAL_ENVIRONMENT.md`。

### H private native-lock/recovery workflow — 2026-10-20

`test_h_feedback_real_lock_recovery_workflow` adds two independent controls
using actual Feedback discovery/revalidation, deployment-lock acquisition,
runtime stop and private global-writeback-state recovery. The lock and flock
are not mocked: an independently opened descriptor must find the lock busy
during revalidation, stop and recovery. The received original lock FD must
be closed on exit and the same lock must then be independently available.
The positive control really removes only its private validated published
writeback state; the malformed-private-PID negative control must retain
state, authority and PID identity/bytes, with no recovery or signal attempt.
Its exception must be the original runtime contract error from the PID
parser, not merely an arbitrary CLI-normalized exception. Only a private
synthetic proc tree is used; every signal attempt is explicitly forbidden.

Removing the sole stop call from an in-memory private Feedback AST makes
both new literal controls fail. This is an oracle-mutation RED, not a product
defect or production fix. The first private harness failed earlier on an
existing non-root-owned finish-state fixture; that log is retained and is
not counted as the oracle RED. The fixture now uses a nonexistent private
finish-state leaf and the real absence check, without faking root ownership
or writer authorization. The tightened private controls plus the original
runtime direct control PASS3. The integrated run is recorded separately in
the current work list/evidence receipt; repeated private/integrated cases
are not additional unique coverage. Production scripts and original test
assertions are unchanged. Manifest registration includes the actual lock
and finish-state source members. This is not real process stopping,
full FD census, injected-close safety, device acceptance or full/check;
the existing REAL_ENV cases remain NOT RUN.


### SCP local package-source holder library — 2026-10-20

The parent content holder freezes only explicitly needed local regular package
originals using held ancestor/file descriptors and one streaming SHA per path.
Repeated request DATA can reuse those hashes; source identity drift poisons
the group without refreshing the baseline. Its total-FD cap and acquisition
deadline are internal static/cooperative checks, not hard I/O supervision.
Entry failure closes held originals without changing replacement files; an
uncertain close remains HOLD on subsequent close calls without retrying slots.
Original operator exception objects and existing causes survive cleanup faults.

The associated direct and real planner/holder/receiver-PTY workflows use only
private files and executable source stubs. Request/dispatch bytes and the
returned record remain DATA, not authenticated native dispatch or fsynced
companion evidence. The original main entry remains HTTP-only, and SCP
preflight/nonempty execution payloads retain SCP_CONTENT_BINDING_REQUIRED.
Native parent/fork source export, reliable request-content journal and manager
ACK are still OPEN. Unknown cleanup residues, asynchronous descriptor handoff,
hard I/O supervision and simultaneous resource/cleanup-failure classification
are not proved by these local cases. Existing REAL_ENV remains NOT RUN;
no full/all/require-full or release proof was produced.


### LOCAL original-package stage companion — 2026-10-20

The reviewed driver extension holds one real package owner in the original
parent scope and borrows that same object into real readiness children.
An actual active namespace lease binds the five original request/script/runner
objects to a file-fsynced, directory-fsynced, critically closed package-source
companion. It remains LOCAL / NOT_EXECUTED / UNKNOWN DATA, never a dispatch,
native observation, completion or ACK authority. File/directory sync, source
acquisition, provider-source close and writer-finish failures revoke the group;
later scopes, fresh baselines and repeated uncertain FD closes remain refused.
Cached foreign/None providers cannot replace the held fixed sibling source.

The seven new canonical modules cover 18 whole tests; uncertain FD cases run
their unchanged assertions once in an owned child, not twice as unique coverage.
Literal driver hunk inverses preserve the original frozen upstream source SHA,
as do all existing access/layout/template source checks. This is not hard I/O
supervision, a native SCP bridge, cold upgrade recovery or device acceptance.
The CLI remains HTTP-only; SCP preflight/execution remains HOLD. Existing
REAL_ENV cards stay NOT RUN and normal full/release gates are unchanged.


### SCP declaration/request DATA and empty-wire boundary — 2026-10-20

The renderer now accepts the explicit lexical SCP method and can create an
original REQUESTED/UNKNOWN/NOT_EXECUTED graph instead of rejecting its method.
This is planning only: no source secret, package grant, native dispatch or ACK
is created. The existing shell still rejects SCP without its unimplemented
content bridge (exit64); actual OS/BIOS/CPLD Bash EOF controls verify zero
nv/ssh/scp/curl calls and no fetch/install, ACK, package or switch-file output.
HTTP remains a separate real request control, not a relabeled SCP workflow.

The CLI remains HTTP-only and native SCP executor/preflight/nonempty payload
remain HOLD. The shell/template bytes are unchanged; the renderer change is
only a fixed method-set/message hunk with an independent literal inverse and
the original frozen source hash. Declaration capability PASS is not a working
SCP pull, manager ACK, device upgrade, full proof or release approval.


### SCP original-request content DATA — 2026-10-20

Explicit SCP declaration scopes retain their selected original package owner in
the original parent, share it with real readiness children and persist the fixed
scp-source-request.json under the original namespace lease. This separate schema2
contains only request nonce, five original prerequisite hashes and needed-package
size/digest DATA. LOCAL schema1 and its full source lifecycle remain unchanged.
CPLD burn/refresh are one retained set; a changed second source poisons the shared
parent/child group before any companion/dispatch/ACK. File/directory sync and the
existing critical writer finish must all return; uncertainty revokes the group.

These REQUESTED/NOT_EXECUTED/UNKNOWN facts cannot reconstruct live authority.
CLI remains HTTP-only; native SCP, source preflight and nonempty execution payload
still HOLD. Local synthetic-package DATA tests are not a transfer, manager ACK,
device/power-loss acceptance, hard I/O supervision or full/release proof.
