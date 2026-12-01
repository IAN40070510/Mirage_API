# Mirage_API 實作與驗收狀態

## 2026-12-01 單機驗收

- `d53ec4bd7efb43d3e168b000caf29a5d2157c1f6` 已提交六個先前暫存檔案。由此提交建置 ARM64 映像後，四模式九容器、部署與還原控制 56 項通過（`job_01M8R50K2A00VCDA3KC35Z6Y87`）；另批實體 PostgreSQL、還原及整鏈 59 項通過（`job_01M8R57HG900F26YTJRMSBJXDG`），四個 GitHub Actions 工作流程均成功。
- G3b：封閉 Gateway 對 20 條路由逐一驗證 Request ID 與簽章 Header 各自缺少或重複，共 80 個精確的 403 與拒絕原因。檢查後資料庫 Receipt 與 Send Lease 皆零。ARM64 `job_01M8R58CS5000XW9BDSGBZTPD9`。
- G5：同 Admission 的兩個 GC 操作爭用時，後提交者以新的 PostgreSQL 快照核對勝者的操作 ID 及原因。相同身分取得原有 Fence，不同身分收到拒絕，只有一列落盤。含 GC 與 Sender 互斥的 PG17 測試共 5 項通過（`job_01M8R5E2TY002JR0K152BX542B`）。此驗收涵蓋 Fence，資料保留期與內容實刪另行驗收。
- G6：切離本次 Compose 的 Sender 傳輸網路，Client 收到固定 503，Admission 增一、Lease 不變。接回後，相同 JWS 重送被拒，新請求原生 200。真實 Sender 容器重啟後再驗證舊 JWS 被拒、新請求取得相同 Body 與唯一 Lease（`job_01M8R54P2300GKMZ192XGS4VBZ`）。[隔離庫存讀取效能](security/world-db/http-latency-baseline.md)另列單機量測。
- 正式 Profile、正式 Sender、G5 部署／實刪、G6 剩餘故障與版本回退仍開放。Trusted Send 維持關閉。

### G6 單一 Sender 混合版本回退實測

在 `3b05cf42129ede11bd3f73c5c6ae86b25364c58d` 的單機 Compose 中，保留 Gateway、資料庫與其餘服務，
將 Sender 替換為既有 `sn-4305d4c` 映像的正式封閉入口。容器健康後核對實際 image ID，
新簽請求回 503，Admission 新增一筆，Lease 無增加。還原候選 Sender 後，
重送原請求被拒，另一份有效請求回 200 且只新增一筆 Lease。試跑
`job_01M8R5P7DC00K3QCNY4X539RP9` 通過。這筆證據只涵蓋單一 Sender 的應用版本切換。

重跑方式：執行既有九容器 `isolated_receipt_candidate` 案例，設定
`MIRAGE_SINGLE_NODE_PREVIOUS_SENDER_IMAGE_ID` 為本機舊 Sender 的完整 `sha256:` image ID。
本輪使用 `sha256:3d94e26e672c4c7c0786ec4813d15d0d4422a2118dde65e3810ddfb62c1153c2`。
測試用隨機 Compose Project，只重建 Sender，禁止拉取其他映像。

### G3b 正式 Publisher Profile 尚待裁決

`medusa_cart_projection.load_contract` 分別提供官方規格與允許匿名訂單
`customer_id=null` 的有效規格。Protected Projector 使用後者，
Publisher 卻要求證據帶有 `official_schema_valid=true`。因此 M-06 完成訂單及
M-07 查訂單的隔離 200 不能簽成官方 schema 相容。正式放行需要
逐操作比對實際核准證據，明確裁決訪客例外範圍；單一平台的測試旗標不足以放行。

## 2026-11-27 單機隔離驗收

- 基線 `170db408c3c0da8a67429bef8b72ca79c998260e`：實體九容器、Compose 與還原控制 55 項通過；另批 PostgreSQL／G5 還原與 G6 整鏈 59 項通過。兩批均無跳過，四個 GitHub Actions 工作流程成功。
- G3b：I-01、C-03、C-04 庫存不足與 C-06 重複完成均傳回具受保護來源的原生 409。測試核對回應、重放、世界版本、Commit 和拒絕來源筆數。I-04 新增空白、帶標點中文及 emoji 三個 SKU，真 Client 以固定 percent-encoded 位元組收到正確數量與版本；ARM64 工作 `job_01M8CX2E9600A8NQJA60ZMCNC2`。
- G5：經同一 Docker daemon 的控制器以固定容器名稱互斥；完整還原與 Marker 讀回成功才釋放。真 daemon 驗證競爭者遭拒、異常時鎖保留及人工對帳後可重新取得，`job_01M8CX7ZEJ00P43AWKZHRVWXCX` 共 22 項通過。操作與復原邊界見[單機 Compose](single-node-compose.md)。
- 發布維持 NO-GO。正式 Publisher Profile、G4 發送放行、G5 部署與清理及 G6 故障與效能矩陣仍依各自驗收表進行。

## 2026-11-25 G3b～G6 安全 Gate 增量（未正式結案）

**2026-11-26 D-74 正式架構選擇：單機 Docker Compose。**
`deploy/single-node/compose.yaml` 把一台 Ubuntu 的 PostgreSQL、Verifier、
Inventory／Cart Executor、Validator、Candidate Publisher、Authorizer、Sender
與 opt-in 隔離 Gateway 組成同一專案；Sender/DB 不發佈 Host 埠，Gateway
僅 `127.0.0.1`、需顯式 `isolated-gateway` Profile。所有角色有獨立
容器 UID、Secret、內網、最小權限要求，Sender/Ingress `restart=no` 並
預留受控 Restore 標籤；沒有任何強制外部 Fence 安裝。
`tools/check_single_node_compose.py` 與 `tests/test_single_node_compose.py`
新增惡意公開埠、DSN 跨角色、Restart、身份複用等拒絕測試；這是**候選部署
與靜態安全規格**，尚未完成正式 Secret provisioning、七服務實際啟動／
網路故障矩陣或 Owner 放行，**G3b～G6 仍是 NO-GO**。

**2026-11-26 SINGLE-NODE-01 資料庫真容器增量：**
`tests/test_single_node_lifecycle.py` 在專用 ARM64 主機以
`mirage-sn-ci-*` 隨機 Compose 專案啟動**本份** D-74 Compose 的 PostgreSQL，
驗證 PG17／正確 DB 身分、無 Host Port、唯一內網、獨立 World Volume、
重啟後 SQL 資料持續存在，並確認僅本次專案的容器／卷回收。
測試需三個獨立 opt-in，普通 CI 為 skip；它不包含其餘八角色或 Gateway
的真 TLS／SCRAM 初始化，**SINGLE-NODE-01 仍 PARTIAL，02～06 仍 OPEN**。
完整執行與安全邊界見 [單機部署文件](single-node-compose.md#獨立-postgresql-生命週期實測single-node-01-子項)。

**2026-11-26 九容器真實 Compose 啟動新增子項：**
`tests/test_single_node_full_stack.py` 在專用 ARM64 拋棄式隨機 Compose
專案內，以同一個真 PG17 Migration 建立九組分離的實體 SCRAM／NOINHERIT
Role 和最小 ACL；短期獨立 mTLS CA 與主機具名 UID POSIX ACL
讓 Verifier／兩 Executor／Validator／Publisher 三 Login／Authorizer／Sender
以及 Gateway 於同台主機全部 **9/9 healthy**。
Gateway loopback HTTPS readiness、缺簽章 403、假 JWS 經 mTLS
失敗 503（這兩種無效請求均不新增 Receipt／Lease）。
追加有效 Ed25519 JWS：真 Gateway→Verifier→Executor→Validator→Publisher
→Authorizer 的 Receipt／Read Source／Candidate／Promotion／Admission
各 1 筆，**Sender 在此 Compose 明確 sealed**，Client 503、
Send Lease 0、重放不得新建授權；這不是原生 200 發送放行。
測後拋棄式容器／卷／網路與短期 Secret 移除。映像從固定 `6e6c4ae` 另建
`mirage-api:sn-6e6c4ae`，原本四服務 `mirage-api:standalone`
未覆寫。這仍僅是`SINGLE-NODE-01/02` 的**隔離真啟動子項**，
合成 Publisher Evidence 不能冒充正式 Profile、全原生路由與 G5/G6
故障 Gate；**G3b～G6 仍 NO-GO**。

**2026-11-26 九容器真 Receipt→Sender 原生 HTTP 增量（仍 NO-GO）：**
不修改 D-74 正式 Compose、Sender CLI 或 Trusted Send 預設值，
`tests/test_single_node_full_stack.py` 增加兩種互相獨立的亂數 Project／DB：
`sealed` 維持真 Gateway→Authorizer 後 `503`／Send Lease 0；
`isolated_receipt_candidate` 僅由測試產生暫時 Compose Sender 命令覆寫，
先執行正式 SCRAM／ACL／Profile 前置檢查，再讓既有 Receipt-only
ASGI 候選於真 mTLS／PG17 環境輸出原生 `200`，同一 JWS 重放 `503`，
Receipt／Read Source／Candidate／Promotion／Admission／Send Lease 各恰好 1。
指定 ARM64 `161.33.154.211`、固定 Runtime Image `mirage-api:sn-cc2e0af`
實測 `job_01M8AZY38J00PN3MRNJT6XCWEW` **2 passed／73.33 秒**，
JUnit `full-compose-receipt-candidate-cc2e0af.xml`；拋棄式容器、資料卷、
網路由測試清理。不代表正式 Sender 可解封，亦未覆蓋所有路由／故障／
恢復或 Owner 簽署；`SINGLE-NODE-01/02` 仍 PARTIAL，G3b～G6 仍 NO-GO。

**2026-11-26 九容器 Inventory I-01～I-04＋並行 CAS 增量（仍 NO-GO）：**
沿用 D-74 正式九服務拓樸與七條分離 mTLS、九個實體 NOINHERIT
SCRAM Login；只在獨立拋棄式專案覆寫 Sender 的測試 ASGI 候選。
新增原生 Client HTTPS 的 I-01 預留 200／未知 SKU 409、I-02 取消
200／重複取消 409、I-03 歷史操作 200／不存在 409、I-04 庫存
200／未知 SKU 409；兩個不同 JWS 的同版 CAS 真並行只有一筆
200、敗者 503，讀回版本 4／剩餘庫存 3。全體 JWS 重放 503。
PG 逐表核對 **11 筆 Ingress／Read Source、10 筆 Candidate／Promotion／
Admission／Send Lease、3 筆 Commit Source、2 筆 Rejection Source**，
拒絕路徑不能自行製造成功起送。ARM64 初步 `job_01M8B3P9E500DE6V9J97FGNH5Q`
**1 passed／41.74 秒**，JUnit `i01-i04-race-candidate-trial.xml`；
完整精確 SHA 雙模式與其餘 16 路由仍須另驗，正式 Sender 不解封。

**2026-11-26 九容器 Cart／Order C-01～C-09 原生與 CAS 增量（仍 NO-GO）：**
第三個獨立 `isolated_cart_candidate` 隨機 D-74 Compose Project 由
短期 Creator Scope 建真 Cart World；再以受保護衍生 Cart／Order
Session／Resource 分別簽 JWS，完整跑完 C-01～C-09 的 **18 筆**
原生 200／指定 409，包含品項增刪改／歷史操作／完成與取消；
Creator 跨 Scope、Cart 冒充 Order、舊版本 CAS 均固定 503。
另以不同 JWS 同時寫同一版 Cart，只准一個 Client 200 和 World Commit，
敗者 503 且不鑄造第二張 Lease；所有成功 JWS 重放固定 503。
含一筆 Inventory 基準 200，真 PG 精確核對 **20 筆 Candidate／
Promotion／Admission／Send Lease、2 筆 Cart Creation、7 筆
World Commit Source、5 筆 Rejection Source**。固定 ARM64 初測
`job_01M8BH30A2008NDD0FV4W72CAP` **1 passed／49.96 秒**，
JUnit `cart-c01-c09-strict-trial.xml`，尚待提交精確 SHA 三模式複跑。
僅測試專用 Sender 覆寫，正式發送和 Owner GO 不變。

**2026-11-26 九容器 Medusa M-01～M-07 原生增量（仍 NO-GO）：**
第四個 `isolated_medusa_candidate` 拋棄式 Project 由真正 Creator
Cart World／派生身分，以固定 Publishable Key 綁原始 HTTP JWS，
核對 M-01～M-07 的 **10 筆**原生 Client 200／400／404，
包含商品已存在時的品項增刪改、完成訂單與 Order Read；錯 Key、
Creator 讀 Cart、Cart 讀 Order、無受保護 Error Source 的重複刪除
和空 Cart 完成皆 503。原生 JWS 重放亦固定 503。
初測先被 Registry 的 `bootstrap_evidence_conflict` 拒絕：三平台
測試 Fixture 使用相同 Contract Hash；改成平台互異 Source／Profile／
Contract Hash 後通過，**未弱化 Registry**。含一筆基準 Inventory 200，
真 PG 精確 **11 筆 Candidate／Promotion／Admission／Send Lease、
1 筆 Cart Creation、5 Commit Source、2 Medusa Rejection Source**。
ARM64 `job_01M8BHBTS700RHXYNDP8VT9MWF` **1 passed／42.25 秒**，
JUnit `medusa-m01-m07-unique-trial.xml`；已核對 `4305d4c171cade278faf70d42b83817a2507ae42` ARM64 JUnit `single-node-exact-4305d4c.xml`：34 passed、0 skipped、199.515 秒，含 sealed、receipt、cart、medusa 四模式。

G5 Compose 還原控制新增同專案 Gateway、Verifier、Sender 全部容器 ID 核對，含已停止的副本。ARM64 工作 `job_01M8BXXKTM00KF7G7DYD7DV7Q2` 實測 21 passed，涵蓋漏列副本拒絕與完整清單通過。部署序列鎖、外部連線排空及 GC 仍待驗收。
**I／C／M 共 20 路由已有 D-74 九容器隔離原生回應子項，但完整變體、
正式 Profile／Sender、G5／G6 和 Owner GO 都仍 OPEN**。

G3b 封閉模式九容器入口：對 I-01～I-04、C-01～C-09、M-01～M-07 分別省略 Request ID 或簽章 Header，共 40 個原生 HTTP 拒絕結果，逐一核對 403 和拒絕原因。PostgreSQL Receipt 與 Send Lease 皆為零。ARM64 工作 `job_01M8BYBEGS001M7YFFK4Y9CNKN` 通過。

G6 九容器 Client 實體斷線子案：I-04 的 TLS Client 收到原生 HTTP 200 狀態前綴後，以 TCP RST 中止連線，沒有讀取 Body。相同 JWS 重送固定 503；PostgreSQL 的 Candidate、Admission 與 Send Lease 計數只增加一筆。ARM64 隔離工作 `job_01M8BY4PQZ00XBA3HJBN7TEZJ8` 通過。此案例未判定中止前核心已緩衝多少 Body；封包遺失、其他故障時點及混合版本回退仍待驗收。

| 階段 | 隔離實測 | 尚未完成的放行條件 |
| --- | --- | --- |
| G3b | ARM64 四個獨立 non-root mTLS 服務與專用 SCRAM、20/20 無簽章路徑拒絕；I-01～I-04 的 8 組、C-01～C-09 的 16 組、M-01～M-07 的 10 組原生 Client 200／指定 400／404／409，均由真 Ed25519 JWS→Verifier→Executor→Validator→Publisher→Authorizer 跨七 TLS Listener、唯一 PG Lease 與 Replay 拒絕隔離驗收；新增每服務**不同實體 SCRAM Login** 的七 TLS 隔離回歸；D-74 真九容器 I-01～I-04、C-01～C-09、M-01～M-07 共 20 路由均有原生 Client 2xx／4xx 子案與派生 Scope、CAS 負面 | **三平台其餘完整錯誤／故障／URL／並行變體**、正式核准 Profile、憑證輪替、正式 Client 安全審核仍未完成，不能把 20 條部分覆蓋當作整個 Gate PASS |
| G4 | Receipt-only Sender 綁定不可變 DB Pin，唯一 Lease；Gateway 原始 HTTP mTLS、授權 Envelope Hash 與 Client 原生 HTTP；隔離七 TLS／真 PG／JWS 重放測試已通過；新增正式 D-74 九容器**臨時測試覆寫**的原生 200／一次 Lease，與正式 sealed 503／零 Lease 雙模式核對 | 正式服務仍封閉 503；不可拿測試覆寫當正式釋出；正式 Sender／Gateway 部署、完整路由與 Client 端安全審核 |
| G5 | 已知 Restore／Purge、不可逆 Lease、密碼學 Anchor 模擬與獨立 PostgreSQL Fence 的隔離回歸；精確 `7ada6fd` ARM64 `53 passed` 額外覆蓋真 SCRAM、舊 Sender SQL DB Trigger、TEMP 偽裝、COMMIT ACK 不確定與標準單機 Profile fail-closed；實際 PG17 `pg_dump -Fc`／`pg_restore` 至另一暫存 DB，還原後先持久隔離再測新舊 Sender，隔離重跑 4/4；新增兩獨立 SCRAM Login、停流確認、實體 ACL／角色繼承拒絕與 Marker 雙帳號讀回的 `restore_bootstrap` CLI；再新增可選主機側 UUIDv4 預期檔與 Sender 啟動前 DB Marker 比對，舊備份／錯 Marker 拒絕 | 正式 Restore 控制面／故障域啟動、完整 DB Restore／GC／部署 Schema 和可選外部 Fence Acceptance；單機不得宣稱防整機快照倒退 |
| G6 | 真 JWS 全鏈經七 TLS／PG Lease／原生 200，JWS 重放阻擋；Sender TCP 停機、復原新 Receipt、COMMIT 後未知 ACK、Known Restore 與實際 Sender mTLS Read Timeout 五類隔離案例均 fail-closed；Gateway Client 下游斷線不重送 | Client 實體掉線／網路封包遺失／跨節點重啟與延遲綜合矩陣、可追溯放行與 Owner 簽核 |

隔離候選分支的 PR 為 [#32](https://github.com/IAN40070510/Mirage_API/pull/32)、[#33](https://github.com/IAN40070510/Mirage_API/pull/33)、[#34](https://github.com/IAN40070510/Mirage_API/pull/34)，全為 Draft／**NO-GO**，正式 `Trusted Send OFF`。#33 確切 SHA `5294d075` 的完整 Python CI **1541 passed／14 skipped**，ARM64 World／Role **258 passed／8 skipped**；#34 的確切 CI 應以該 PR 最新 SHA 與 Actions/JUnit 為準，不能沿用前一版的數字冒充。上述 ARM64 是獨立 `161.33.154.211` 測試區，未修改共用 Oracle 既有部署。

本輪 #34 ARM64 隔離驗收：G6 Sender 停機／新 Receipt 復原／已提交 Lease 回覆遺失／Known Restore **3/3**（其中停機與復原同一案例）；Gateway＋Sender 回歸 **26 passed**，工作 `job_01M891JFMM006JBZV10PKQHQVE`；新增同一 Client HTTP 真 Ed25519 JWS→Gateway→Verifier→Executor→Native Validator→Publisher→Authorizer→Sender 的七 TLS Listener 單案例 **1 passed**，工作 `job_01M891W4M600PCGRJD3A0RNZ1T`。該七 Listener 測試使用短期獨立測試 CA 與拋棄式同一 PG schema；各 mTLS Listener 真正獨立，資料庫角色最小權限的完整正式分離仍由別項 Role 驗收與部署 Gate 限制，**不可把此 Lab 視為正式可用性證明**。

較新提交 `1a9fe1f` 的 I-01～I-04 真 Client 七 TLS 完整回歸：ARM64 工作 `job_01M892PB7400PMHA4BNXD22W6A`、`28 passed`、JUnit `/tmp/mirage-g3b-g6-20261125.AsFBoE/g3b-i01-i04-exact-1a9fe1f.xml`；新 Cart／Order 測試 `tests/test_g6_cart_full_real_chain.py` 以 Creator→Derived Cart→Derived Order 的有效短期 JWS 經同樣七 Listener，逐筆精確核對 C-01～C-09 的 16 個指定 Client 原生 200／409 子案例及每張 Replay、Promotion、唯一 Lease，另對 Creator 跨 Scope、Cart 假冒 Order Capability 與舊版本 CAS 要求 503。這只是隔離 Sender 的證據，不是正式 production Sender 切換或 Owner 的 Gate 簽署。

`a53893af` 的 C-01～C-09 確切 ARM64 工作 `job_01M8932BYQ005T61RAE9NE927E`：`29 passed`、JUnit `/tmp/mirage-g3b-g6-20261125.AsFBoE/g3b-cart-exact-a53893a.xml`、文件 2182 functions／69 guides PASS。續新增 `tests/test_g6_medusa_full_real_chain.py`：M-01～M-07 共 10 個 Client 原生 200／400／404、10 筆真 PG Promotion／唯一 Send Lease、10 次即時重放拒絕，錯 Publishable Key／Creator 跨 Scope／缺 Item／空 Cart complete／Cart 假冒 Order 503。Medusa Projector 從 repo 固定的 OpenAPI 來源獨立重建 Payload；不允許 Gateway 虛構 Medusa 4xx。全路由均仍需按完整錯誤／故障表逐項簽收後才可放行。

`7ada6fd` 三平台固定 SHA ARM64 合併回歸：`job_01M8939FXM001KK15ZBTSGNCTK`、**30 passed**、JUnit `/tmp/mirage-g3b-g6-20261125.AsFBoE/g3b-all20-exact-7ada6fd.xml`；I/C/M 共 34 個指定原生回應、相互隔離的短期 JWS／PG Promotion／Send Lease 與逐筆 Replay 拒絕。G5 標準單機獨立回歸：`job_01M893DRJW00Z7GF0MPMZR6H75`、**53 passed**、JUnit `/tmp/mirage-g3b-g6-20261125.AsFBoE/g5-standard-roles-exact-7ada6fd.xml`。兩者均只在可拋棄 PostgreSQL／loopback TLS Lab 驗證，詳見[標準單機驗收表](security/world-db/single-node-restore-profiles.md)，所有全域 Release Gate 仍 NO-GO。

`1f8e62fe6667f566a40bcbe8c806429998377426` 七個獨立實體 SCRAM Login 的精確版本：ARM64 `job_01M8953AMR00TSERDB5NXY5VA7` **127 passed**、G5 `job_01M8955K0M00RTNRA0C2F9V3VW` **37 passed**，GitHub Python 全套 **1555 passed／14 skipped**，World DB／四服務／容器 CI 全部成功，參見 [#34 驗收索引](https://github.com/IAN40070510/Mirage_API/pull/34#issuecomment-7160311938)。本輪再新增 C-03 同版雙 JWS 並行寫入真七 TLS／PG 的候選負面試驗：只允許一筆 World Commit／Client 200，另一筆固定 503，並驗證沒有第二次可發送 Lease；正式矩陣的其他 CAS／斷線／復原案例仍 OPEN。

G6 再新增 I-01 原生 Inventory 同版雙 JWS 真 HTTPS 併發 CAS：兩筆各自合法的 Reservation 對版本 3 同時競爭，一筆 Client 200／世界版本 4、另一筆固定 503；核對真 PostgreSQL 只有一筆 Commit Source／World Operation、兩個 JTI 重放都遭拒，且獨立 I-04 GET 重建唯一勝者的庫存。與 C-03 相同，這是單一隔離子案例而非完整壓力／跨故障域釋出證據。

G5 實際備份還原增量 `tests/test_g5_real_restore.py`：專用 ARM64／拋棄式 PostgreSQL 17.6，在**同一測試 Cluster 的兩個不同資料庫名稱**，以真正 `pg_dump -Fc`、`pg_restore` 驗證舊備份仍含 `SEND_AUTHORIZED` 而沒有後來的 Restore marker；開放 Sender 前補寫可持久 marker 後，新 Sender 零 Lease、舊 Sender 直接 SQL 被 Trigger 拒絕。隔離實驗 `job_01M89BEPRS009SYR2E1N2CV6Y6` 一次 PASS，`job_01M89BFA0W00APSBDM74NY4RYF` 再三次 PASS，JUnit 置於 `/tmp/mirage-g3b-g6-20261125.AsFBoE/g5-real-pgdump-restore-*.xml`；暫存還原資料庫殘留 **0**。測試需明確 `MIRAGE_G5_REAL_RESTORE_ISOLATED=true` opt-in，普通 CI 跳過；證據**不包含**正式啟動編排、整機快照回滾防護、GC 或 Owner 簽核，完整 G5／G6 仍 OPEN。

G5 後續受控 post-restore 子程序：`src/deception/security/restore_bootstrap.py` 的 CLI 要求停流與還原完成雙確認；Recorder 只能 INSERT，另一個實體 Sender 只能 SELECT 回讀 UUIDv4 Marker，必須同 DB／Schema、NOINHERIT／無 membership、無跨角色權限。`tests/test_restore_bootstrap.py` 的前置拒絕，加上 `tests/test_g5_real_restore.py` 真還原後的惡意 `GRANT UPDATE`／`GRANT ROLE` 失敗、撤權後可落盤及重送冪等，ARM64 候選實驗 `job_01M89CJ65400KV54JB1A9MP0W7` **5 passed／暫存還原 DB 殘留 0**；另合併 G5 回歸 `job_01M89CGEPX00X3SY807Y01DRF1` **53 passed**。此子程序**無法自行證明**部署真的停流、也不會在正式 Sender 重啟時自動執行，不是整階段正式驗收 PASS；仍需精確提交 SHA 複驗、真 Restore 啟動編排／Purge／GC／G6 故障矩陣。

G5 增量 Docker 停流順序候選：`controlled_restore.py` 綁定完整 Docker ID、原始容器名稱、`ingress`／`sender` opt-in Labels 與 `RestartPolicy=no`，執行精確 stop 後三次以上確認已退出／PID=0，再串入受控 World Restore 回呼及兩獨立 SCRAM Marker 落盤／讀回。錯誤時一律不呼叫啟動／Release。`tests/test_controlled_restore.py` 覆蓋 manifest、惡意 daemon inspect、停流順序及每個階段故障，另提供明確 opt-in 的無網路 disposable Docker 真停機測試。此功能只驗證已列名 Docker 程序，沒有全 Gateway／旁路盤點、同步 Docker daemon 競爭控制或在途封包證明；`SINGLE-NODE-03` 仍 OPEN。

G5 Sender 啟動前隔離子控制再新增 `MIRAGE_G5_EXPECTED_RESTORE_EVENT_FILE`：檔案留在 World DB 備份域外，若設定則 Sender 必須在封閉 mTLS App 建立前以自己的實體 Login 確認同一 UUIDv4 Marker；真 PG17 舊備份未含事件先拒絕、受控寫入後才可組裝封閉 Sender，錯 UUID 與異常 Secret 檔拒絕。ARM64 提交前 `job_01M89EDYPT00JQ1HZGC0S00TJS` **6 passed**（含真 Restore）、`job_01M89EERVW000JZ6C7YQ4ZM7G3` **6 passed**（Sender 組裝／配置負面）。仍須精確 SHA 重跑；未配置該檔、全機一起回滾或未真正停止流量都不能由這個選配子控制證明，G5／G6 Gate 保持 OPEN。

G5 追加真還原後 GC／Purge 邊界：同一 `tests/test_g5_real_restore.py` 在獨立 PG17 恢復副本完成 Known Restore Marker 後，核對唯讀 `reconcile_send` 即使看不到 Lease 也 `retry_permitted=False`；針對舊備份留下的 `SEND_AUTHORIZED`，新增實體 Snapshot Purge Fence，原 GC UUID 重送冪等、異 ID 重綁拒絕、原始 Envelope 不改寫且無新 Send Lease。ARM64 隔離 `job_01M8ABADVY00ZQPFE8B0W2237Q` **1 passed**／還原測試 DB 殘留 **0**。這不等於清除 Snapshot bytes、完整 GC 保留期、崩潰後自動恢復或 G5 正式 Gate PASS。

G5 恢復唯讀彙整：新增 `ProtectedRestoreQuarantineSummary`、`PostgresProtectedSender.summarize_known_restore_quarantine()`，**有 Marker 才能**在一條 SQL Snapshot 取得受保護授權總數、已授權無 Lease、已起送／結果不明、終態、GC Fence、Lease 和非預期狀態之計數；輸出不帶 Receipt/Lease ID，也永遠不可重送。ARM64 `job_01M8ABGMAR00N443VFMRZGZZKS` **2 passed**，包含沒有 Marker 先拒絕、既有已起送 Lease 分類，以及真還原／Purge 副本分類，暫存 DB 殘留 **0**。此為受控恢復的局部觀察資料，不能證明先前網路 bytes 沒送出，也不是自動恢復或正式放行。

## 已實作範圍

| 階段 | 可使用能力 | 驗收邊界 |
| --- | --- | --- |
| 唯讀世界 | 不可變 scope／snapshot、完整性摘要、唯讀准入 | 合成商品展示可獨立啟動，預設固定文字備援。 |
| 共享儲存 | PostgreSQL Session 映射、CAS、epoch、Lease、Watermark | migration 001–016；資料庫錯誤不建立替代世界。 |
| 投影與契約 | 固定來源、核准差異、Registry／Profile 撤銷 | 支援商品展示及七項原生 Store 映射，不批准完整 Medusa Store。 |
| 准入與傳輸 | Grant／Claim、Cutover、起送授權與緊急撤銷 | 精確最終 bytes 與單次發送；ASGI 完成不表示客戶端已收到。 |
| 互通及故障 | Python／Node 固定向量、未知提交、網路中斷及真正 PG 崩潰恢復 | 多程序及隔離實測，不宣稱任意生產組態符合性。 |
| 業務事件 | 訪客購物車、合成訂單、庫存預留／取消、冪等恢復 | 明確啟用可信入口才可寫入；不連真實庫存或付款。 |
| 請求 Audit | 假名化觀察、驗證結果及 Grant 原子關聯 | 不保存原始憑證、不回補歷史，也沒有公開稽核匯出。 |
| 原生時間 | UTC 格式及順序檢查、單調業務時間 | 回撥不延長 Lease；讀寫都拒絕不合法歷史。 |
| 獨立客戶端 | HTTPX 請求摘要介面 | 固定 wire 向量驗證，不需要外部 Gateway 原始碼。 |

## 驗收紀錄

2026-11-18 的模組基線為 **1221 passed、7 個明列 opt-in skipped，0 failed／errors**。四批共 1228 個 testcase 身份與原收集清單一致，來源 hash 在執行期間未變；這個數字是發布整理前的實測，不冒稱後續 GitHub commit 的 CI 結果。

七項 skip 分別是四個隔離容器案例、還原，以及 Medusa 身份／實際 Gateway 兩項。容器四項與原 pg_dump／pg_restore 測試已在該輪 ARM64 另通過，身份兩項另有 2026-11-17 的實際 Medusa 驗收。skip 與通過分開記錄。

### 2026-11-20 七項隔離整合驗收

| 具名測試 | 隔離驗證內容 | 最終結果 |
| --- | --- | --- |
| `tests/test_medusa_live.py::test_real_medusa_customer_identity_and_logout` | Medusa 2.22.4 合成管理員／顧客、Bearer／Cookie、登出及 Session 隔離 | PASS |
| `tests/test_container_runtime.py::test_packaged_trusted_service_guest_checkout` | 已封裝 Mirage 的訪客購物車、冪等下單與取消庫存回補 | PASS |
| `tests/test_container_runtime.py::test_packaged_native_store_mapping` | 原生 Store 路由、商品／訂單關聯、衝突拒絕及投影核准證據 | PASS |
| `tests/test_container_runtime.py::test_packaged_profile_revocation_requires_explicit_isolated_opt_in` | 僅在可丟棄 DB 永久撤銷 Profile，確認原生 API 拒絕且安全投影保留 | PASS |
| `tests/test_container_runtime.py::test_packaged_key_revocation_requires_explicit_isolated_opt_in` | 僅在可丟棄 DB 撤銷簽發 kid，確認舊授權無法增加世界／Replay／准入 | PASS |
| `tests/test_database_restore.py::test_restore_preserves_world_receipts_and_profile_tombstones` | `pg_dump -Fc`／`pg_restore` 到**另一個資料庫名稱**，比對整張表的內容摘要、世界與撤銷墓碑 | PASS |

備份前在來源**合成**資料庫觀察到 `world_snapshots` 8、`world_events` 5、`world_commit_receipts` 9、`projection_profile_revocations` 1、`response_audit` 51、`ingress_refusal_audit` 5、`trusted_key_revocations` 1 筆；測試核對每張表的行數與排序後 SHA-256 摘要相等，並重新載入快照、驗證撤銷仍生效。這不是正式商店的備份驗證，也不代表 PITR／跨區復原通過。

**mTLS 首次失敗與重驗：** 原測試以 `openssl req -x509` 產生的短期 CA 缺少 X.509 `keyUsage`，Python 3.13／OpenSSL 嚴格驗證會報 `CA cert does not include key usage extension`，導致 HTTPS 探測逾時。這次只在測試容器使用獨立 `OPENSSL_CONF`，讓該自簽 CA 增加 `keyUsage = critical, keyCertSign, cRLSign`，不放寬 TLS 驗證、不修改測試執行邏輯或服務端憑證信任，隨後同一具名案例 **1 passed（10.06 秒）**。可重現的測試用 CA 設定重點如下；正式 CA 另依自己的 PKI 政策處理：

```ini
[req]
distinguished_name = req_dn
x509_extensions = v3_ca
prompt = no

[req_dn]
CN = Mirage acceptance CA

[v3_ca]
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
```

**測後撤權與清理：** 測試用五個容器、三個具名卷、隔離網路、短期金鑰、合成帳號及秘密檔案均已刪除；原有七個 Mirage／Medusa staging 服務保持運行。連線工具 Gateway SSH 的專用 `ubuntu` 公鑰已從 `authorized_keys` 精確移除，只保留使用者原始的 Windows 公鑰；Gateway 伺服器登錄為零，執行中工作／排程為零，使用者再從 Windows 以原私鑰登入並確認原公鑰指紋。此撤權只針對此次 Gateway SSH 身分，不是對主機所有使用者／外部權限的完整稽核。

ARM64 映像驗證了 non-root 10001:10001、唯讀 root filesystem、健康、安裝模組 hash、原生／合成交易及撤銷。時間回撥探測確認下單／取消、原收據與上下文重播、庫存回補與 Lease 不變。另以獨立 PostgreSQL volume 在提交後 SIGKILL 再啟動，查回相同版本、state hash、結果摘要與原 attempt，重試不重複預留；這不是主機斷電或跨區災難恢復測試。

發布整理新增獨立 HTTPX adapter，改用 Mirage 自身介面執行核心 HTTP 測試，避免公開 clone 必須搭配私有 checkout。GitHub Actions 使用獨立 PostgreSQL、Node 固定向量、文件檢查與 Compose 的 16 請求驗證；各 commit 的實際結果以 Actions 及其 JUnit／HTTP 報告為準。

## 可重現檢查

```sh
python tools/check_documentation.py
python -m pytest -q
```

```sh
docker compose up --build -d --wait --wait-timeout 180
docker compose exec -T mirage python tools/verify_domain_api.py --domain ecommerce --base-url http://127.0.0.1:8000
```

## 執行位置與交付

本機／CI 執行 pytest、客戶端及 Mirage 程序；SSH 隔離驗收由 Ubuntu 提供 PostgreSQL、Medusa／Redis 及 ARM64 映像。程式透過明確白名單、脫敏與 SHA-256 核對的封存建置，未將私鑰放入映像。測試容器、專用資料庫、volume、隧道及短期私鑰已清理，原報告與驗收映像保留。

## 目前限制

預設展示服務是合成商品查詢；可信交易入口需要部署者配置 JWS 身份、公鑰與 PostgreSQL。正式攻擊判定器與導流由外部系統負責。L3 真實資料銜接維持停用；不提供完整 Medusa API、真實付款／配送／退款、產品刪除生命週期、集中稽核平台或生產秘密輪替管理。

自有程式與文件採 Apache-2.0。採用套件、固定來源與模型權利見[授權表](licensing.md)；通過本版具名測試不代表任意部署通過 Protocol v1.1 符合性。
