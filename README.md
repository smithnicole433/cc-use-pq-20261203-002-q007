# 站间材料安全交换网关

用于两个协作站在同一受控主机上部署发送簿和接收网关。接收端监听回环地址，真实交换使用 TLS 1.3 双向认证。网关比对业务信任目录中的客户端证书指纹，并独立核对发送站的 Ed25519 报文签名、目标站、流水范围和正文摘要。发送端校验站点域名、CA 和接收端证书指纹。示例的站点身份和材料在临时目录生成，验收结束后销毁。

## 验证和运行

固定 Node.js 22.23.4，无第三方 npm 包。合成 X.509 证书由本地 OpenSSL 生成，报文与回执使用 Node 内置密码库。执行 `npm test`、`npm run build`、`npm run acceptance` 可验证受控的站间通信、隔离处置、按序放行与签收；执行 `npm run policy` 可运行路由规则版本化迁移的合成端到端验证（公告、限时承诺、规则生效、重启复核与旧件原记录查证）。

`npm start` 和 `node bin/gateway.js --help` 显示命令。接收端使用 `node bin/gateway.js serve` 后跟本地配置文件路径。配置包含 `trust`、`database`、`sealKey`、`tls`，可选 `port`，默认 7443。附件文件路径相对配置目录。服务端 TLS 的 `key`、`cert`、`ca` 分别指定服务私钥、服务证书和信任 CA 文件。授予能够读取本地配置与材料目录的服务账户所需的文件权限，并将私钥和数据库留在受控主机。

信任目录记录 `localStation`、`maxAgeSeconds`、`futureSeconds`、`stations`、`routes` 和 `receiptSeal`。每个远端站提供 `id`、`certificatePins`（叶证书 DER 的 SHA-256）及 `messageKeys`（每项填写 `id`、`publicKey`、`notBefore`、`notAfter`）。每条路由指定 `from`、`stream`、`mediaTypes` 和 `maxAhead`。回执印鉴填 `id` 和 `publicKey`。私钥由 `sealKey` 指向，且报文与回执使用不同密钥。接收库固定信任目录的首次绑定，变更语义配置后打开现有库会报冲突。单纯调整列表顺序不会改变绑定。

发送端使用 `node bin/sender.js` 下的 `stage`、`send` 和 `receipt`。三个命令均使用配置、传输流和材料编号，`stage` 再接媒体类型、处置标记和材料文件位置。发送配置使用 `identity`（`source`、`destination`、`keyId`、`streams`）、`database`、`signKey`、`receiverSeal`（回执印鉴 `id` 和公钥文件 `publicKey`）、`tls`、`port` 和 `serverPin`，可选 TLS `servername`，默认 localhost。发送簿固定站点身份，先持久签发再传输。同一传输流和材料编号可原样重试，换正文或声明需使用新编号。

## 接收规则

- `POST /v1/frames` 通过已登记的 TLS 端点提交 JSON。正文包含 `claims`、`signature`、`content`。签名和正文均为标准 Base64。签名对键名递增的 UTF-8 JSON 声明执行 Ed25519。
- 声明字段为 `version`、`from`、`to`、`stream`、`id`、`seq`、`prior`、`sentAt`、`keyId`、`mediaType`、`handling`、`payloadDigest`。版本为 1，序号从 1 开始，前一帧字段分别填写前一份规范声明的 SHA-256 或首帧的 64 个 0。时间为 UTC、含三位毫秒，正文最多 192 KiB。支持纯文本、PDF 和 PNG，`handling` 接受 routine 或 review-required。
- 接收顺序以每个来源站和传输流的持久水位为准。有缺口的合规来件在允许的距离内暂存，先验证材料及身份，随后等缺口补齐。校验要求包括签发时密钥已生效、到达时符合接收时窗、正文与签发摘要一致。
- 连续帧遇到复核标记或路由、媒体不匹配会进入隔离。被拦材料的正文不会通过通信接口返回。媒体识别核对协议声明与基本格式标记，材料内容供后续业务核对。只标记为人工复核的来件可以放行。不可放行的材料由本地经办人拒绝，拒绝也会留下正式处置和签收序号。
- 同一材料编号或序号出现互斥的有效签发时，网关保全该流和签发证据，停止进一步接收和导出。其他站点与流独立。在来源或正文验证失败之前不产生签收凭据。
- `GET /v1/receipts/{stream}/{id}` 只按通信证书对应站点查本方来件。响应区分暂存、隔离、放行、拒绝和保全。发送簿先验证印鉴和来件绑定再更新本地状态；较旧的暂存凭据不覆盖较新的正式处置。

## 路由规则版本与媒介迁移

某条 `from/stream` 路由的允许媒介不再写死在配置里。信任目录中的 `routes` 仍是首次绑定的身份与传输基线（其媒介列表播种为该路由的**规则 v1**，参与库指纹绑定，改配置语义仍会触发 `trust_binding_changed`）；此后的准入调整通过网关登记为数据库内不可变的**规则版本**，按生效时间在接收、排空和复核三个时点确定性求值，不依赖每次 CLI 读取哪份配置文件。规则版本、公告和限时承诺均由接收回执印鉴做链式签名凭据，可用 `gateway.verifySignature` 或导出回执验签。

适用范围显式到单条路由：每条规则版本只覆盖一个 `来源站/传输流` 的完整 `mediaTypes` 列表与 `effectiveAt`；公告同样按路由登记并列出停止的媒介和生效时刻。未涉及的路由不写新版本、不重建库，水位与既有签收不受影响。

迁移工作流（均为受信任本地服务账户执行的 CLI，输入为小 JSON 文件）：

1. 登记公告：`node bin/gateway.js announce 配置 来源站 传输流 公告文件`（别名 `notice`）。文件含 `id`、`withdrawMedia`（如 `["application/pdf"]`）、`effectiveAt`（UTC 毫秒时间）、`operator`、`reason`。公告只声明何时停止何种媒介，本身不改准入。
2. 为个别**已登记签发件**登记明确的限时接收承诺：`node bin/gateway.js promise 配置 来源站 传输流 承诺文件`（别名 `commitment`/`commit`）。文件含 `id`、`itemId`、`digest`（发送簿 `stage` 输出的签发摘要，承诺精确绑定该份签名）、`mediaType`、`validFrom`（可省略，默认登记时刻）、`validUntil`、`operator`、`reason`。承诺仅在有效期内、且摘要与来件完全一致时，豁免该件的 `unapproved_media`；不豁免正文格式标记不符、摘要不一致或人工复核标记。
3. 登记并生效新版准入规则：`node bin/gateway.js activate 配置 来源站 传输流 规则文件`（别名 `rule`）。文件含完整 `mediaTypes`、可选 `effectiveAt`（省略即登记时刻生效）、可选 `noticeId` 关联公告、`operator`、`reason`。版本号按路由单调递增；`effectiveAt` 未到的版本是“已登记待生效”，当前规则仍是上一版。
4. 查询：`node bin/gateway.js policy 配置` 列出全部路由及当前版本；`node bin/gateway.js policy 配置 来源站 传输流`（别名 `rules`）列出该路由的全部版本、公告、承诺（含 `valid/scheduled/expired` 与是否已用于放行）和当前规则。`node bin/gateway.js explain 配置 来源站 传输流 材料编号` 给出该件记录的规则版本、最新回执解释和按当前时钟的实时策略结论。
5. 查待办与处理原件仍用 `holdings` 与 `review`。`holdings` 每件附带 `policy`：当前适用规则版本、是否被规则允许、命中的承诺、原因码和中文解释；条目中的 `holds` 是入库/最近一次决策快照，`policy.reasons` 是按当前规则的实时重估。

裁决语义：

- 来件到达时按**到达时点**的当前规则求值，并把规则版本、摘要与完整解释快照写入材料和暂存/隔离回执。
- 缺口排空到某件时按**排空时点**的当前规则与有效承诺重新求值，刷新快照后再决定自动放行或转隔离。因此只拿到过 `buffered` 暂存回执的旧件，在公告/新规则生效后不能凭旧状态自动获许：无有效承诺即按新版进入 `unapproved_media` 隔离，由经办人 `deny` 留下正式拒绝签收；有绑定摘要且在有效期内的承诺件照常完成。
- 复核提交时再次按**复核时点**求值。若审核员提交的 `release` 在当前规则下已不成立（例如旧 `local_review` 待办所属媒介已被新版移除且无承诺），返回 409 `review_policy_stale` 并在 `error.details.policy` 中给出适用版本、原因与解释，事务回滚、不产生签收；审核员可改按当前规则 `deny`。若拦截原因与当前版本一致（如基线硬拦截），仍返回 `hard_hold` 并附带同样的策略细节。重启进程后库内版本与承诺原样保留，复核结论只由库状态和时钟决定。
- 已正式放行材料的历史签收不被回溯改写：放行回执与导出项记录当时的 `ruleVersion`/`ruleRef`/规则摘要，`export` 会核对材料绑定、回执链、印鉴以及放行回执与 `policy_versions` 中的规则摘要一致；`audit` 与 `audit-stream` 继续核验回执链、原签发证据和逐序号水位。

`samples/policy-migration.js` 用合成 PDF/纯文本材料和真实 mTLS 发送链路完整演练上述流程，并在网关两次重启后复核、导出查证 v1 旧件；`tests/policy.test.js` 以注入时钟覆盖版本切换、承诺窗口失效、重启复核、作用域隔离和 v1 库升级保水位。

## 本地复核与交付

以受信任的本地服务账户运行 CLI。使用 `holdings` 查询隔离声明，`review` 读取包含 `id`、`digest`、`decision`、`operator`、`reason` 的处置记录，`decision` 可为 release 或 deny。复核需匹配当前隔离条目和原签发摘要。重复提交同一处置可以取回原回执。媒介规则迁移用 `announce`、`promise`、`activate` 登记公告、限时承诺和新版规则，用 `policy`、`explain` 查适用版本，详见上一节。

`export` 输出已经放行、正文及印鉴都通过检查的材料。导出返回下一页所用的签收序号。材料正文以 Base64 输出，不接收对端提供的文件名或路径。`audit` 核对回执链与原签发证据，`audit-stream` 核对每条传输流的连续处置和水位。输出包括已检查的范围和问题，发现完整性问题时退出码为 2。分页核验可在受信任的本地数据库内定位异常，另行保管真实的对外签收凭据才能比对数据库尾部是否被截断。
