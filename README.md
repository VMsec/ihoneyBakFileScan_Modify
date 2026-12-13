# ihoneyBakFileScan_Modify

[![GitHub stars](https://img.shields.io/github/stars/VMsec/ihoneyBakFileScan_Modify?style=social)](https://github.com/VMsec/ihoneyBakFileScan_Modify)
[![GitHub forks](https://img.shields.io/github/forks/VMsec/ihoneyBakFileScan_Modify?style=social)](https://github.com/VMsec/ihoneyBakFileScan_Modify)

一款多线程批量网站备份文件泄露扫描器。

自动根据域名生成变体字典，扫描常见备份文件（如 .zip、.sql、.bak、.tar.gz 等），优化内存占用，支持代理、自定义字典、进度条显示。

![ihoneyBakFileScan_Modify](https://socialify.git.ci/VMsec/ihoneyBakFileScan_Modify/image?description=1&descriptionEditable=%E4%B8%80%E6%AC%BE%E5%A4%9A%E7%BA%BF%E7%A8%8B%E6%89%B9%E9%87%8F%E7%BD%91%E7%AB%99%E5%A4%87%E4%BB%BD%E6%96%87%E4%BB%B6%E6%89%AB%E6%8F%8F%E5%99%A8%EF%BC%8C%E5%A2%9E%E5%8A%A0%E6%96%87%E4%BB%B6%E8%A7%84%E5%88%99%EF%BC%8C%E4%BC%98%E5%8C%96%E5%86%85%E5%AD%98%E5%8D%A0%E7%94%A8%E3%80%82&font=Inter&forks=1&issues=1&language=1&name=1&owner=1&pattern=Floating%20Cogs&pulls=1&stargazers=1&theme=Dark)

## 快速使用

从文件读取的 URL 建议格式（每行一个）：

```Bash
https://www.example.com
http://test.com:8080
https://sub.domain.net/
```
在 1GB 内存 VPS 上，建议线程数 100–200（500 线程可能导致连接池警告或网络瓶颈）：

```bash
python3 ihoneyBakFileScan_Modify.py -t 150 -f url.txt -o result.txt

Bashpython3 ihoneyBakFileScan_Modify.py -u https://example.com -t 100 -o result.txt
```

# 1. 简介
 ## 1.1 网站备份文件泄露的危害

攻击者可直接下载数据库备份（.sql/.sql.gz）、源码备份（.zip/.tar.gz/.rar/.7z），获取管理员账号、密钥、敏感配置。

泄露物理路径、后台地址、服务器信息，便于进一步渗透。

大文件备份往往包含更多历史版本数据，易被用于代码审计或供应链攻击。

高危漏洞之一，可能导致整站被接管。

## 1.2 依赖环境

pip install -r requirements.txt

```Bash
textrequests[socks]>=2.32.0
fake-useragent>=2.0.0
humanize>=4.9.0
tqdm>=4.66.0
```

## 1.3 核心功能

常见备份后缀（可自行扩展）：text.7z .backup .bak .bak.sql .bz2 .db .dmp .dump .dump.sql .gz .jar .rar .sql .sql.bak .sql.gz .sqlite .sqlite3 .tar .tar.bz2 .tar.gz .tar.tgz .tar.xz .tbz .tbz2 .tgz .txz .war .xz .zip

自动生成域名变体（根据域名智能拆分）：

https://baidu.com → ['baidu.com', 'baiducom', 'baidu_com', 'baidu', 'com']

https://www.baidu.com → ['www.baidu.com', 'wwwbaiducom', 'www_baidu_com', 'baidu', 'www', ...]

多级子域（如 aaa.bbb.ccc.ddd.com） → 约 9 个变体（完整、去点、换下划线、去子域、去 TLD 等）

## 文件名字典（代码中可切换）：

77 条默认（推荐，轻量）：tmp_info_dic = ['1', '127.0.0.1', '2010'...'2026', 'admin', 'backup', 'bak', 'database', 'db', 'dump', 'wwwroot', 'root', 'log', ...]

130 条扩展（已注释掉，可手动切换，包含中文如 '数据库备份'）：tmp_info_dic = ['0','00','000','数据库备份',...]

## 新增特性（准确性优先版）

命中确认（默认开启，--loose 可关闭）：
- 归档类后缀必须通过魔数验证：对 HEAD 报告的可疑响应再发一次 `Range: bytes=0-1023`，实读前 1KB 判 `PK/gzip(1f8b08)/BZh/xz/7z/Rar/SQLite/ustar`，HEAD 只做预筛，不直接采信。
- 文本类后缀（.sql/.bak.sql/.dump/.dump.sql/.sql.bak）必须命中 SQL/dump 特征（`CREATE TABLE`/`INSERT INTO`/`-- MySQL dump`/`/*!40101`/`/*M!` 等），纯文本页面不会被当成备份。
- 无魔数后缀（.bak/.backup/.dmp）：含 NUL 字节按二进制判，纯文本则要求 SQL 特征，否则丢弃。
- 响应带 `Content-Encoding` 时先解压再判魔数，规避“gzip 挑战页伪装 .gz”的误报。
- 统一过滤 WAF/错误页特征（含中文“拒绝访问/非法请求/页面不存在”、Cloudflare/Incapsula 等）。
- 指纹除状态/类型/长度/前 64 字节外，兼容 ETag、Last-Modified，软 404 长度随机变化的站点也能识别。
- 文件大小优先取 `Content-Range` 总长，Range 响应不会被误记成 64B。

软 404 / catch-all 识别：
- 用 3 个不同后缀（.txt/.zip/.sql）的随机名探测不存在页，任一同指纹即判定 catch-all。
- 低置信命中（无魔数可验）额外做一次“同后缀负样本”比对（每个后缀仅探一次，有缓存），站点若对任意 `<name>.<后缀>` 返回同样内容直接丢弃。

稳定性：
- Content-Length / Content-Range 解析全容错（脏头、`123, 123`、缺省），读样本异常退化为空样本不再抛栈。
- 站点中止前先 drain 在途请求，避免 `session.close()` 与工作线程竞态。
- 无 scheme 目标自动 http/https 双向探测，http 跳 https 自动跟随升级。
- 连接层仅对 connect 做 1 次重试（不放大 read 超时）；`trust_env=False` 避免系统代理干扰 `--proxy`。
- Ctrl+C 优雅退出，已命中结果即时落盘。

速度：
- UA 池与 header 模板启动期一次构造，去掉 fake-useragent 的逐请求开销。
- 每个候选只做一次后缀判定；命中确认只多 1 次 Range GET（命中稀疏，几乎不增加总请求量）。
- `--site-workers` 支持多站点并行（默认 1）。
- 本地模拟站点（2320 候选、20 线程、12 种陷阱场景）实测：原版 3.8~8.8s，新版 1.1~1.5s，全部场景均快于原版。
- 读样本后按 Content-Length 少量 drain，保住 keep-alive 连接复用；大文件不 drain 直接断开。
- 结果文件句柄常驻，命中密集时不再反复 open/close；`--jsonl` 直接产出结构化结果。

其他原有特性：断点续扫（--resume）、HEAD 预检（--no-head）、候选优先级排序、--delay 限速、魔数兜底。

## 回归测试（tests/）

`tests/fake_sites.py` 内置 12 种目标行为，覆盖真命中与各类型误报陷阱：

```
clean          真实备份（7 个）+ 统一 404
catchall_bin   任意路径 200 + 固定 1KB 二进制
catchall_dynbin任意路径 200 + 随机长度二进制
catchall_text  任意路径 200 + 中文 WAF 页
gzip_waf       octet-stream + gzip 压缩的挑战页
spa            任意路径 200 + SPA 外壳（软 404）
tiny_head      HEAD 200/2B，GET 404
head_liar      HEAD 谎报 1MB，GET 404
mislabel_zip   zip 实体被错标成 text/html
soft404_text   任意路径 200 中文提示，长度随路径变化
sql_mariadb    /*M! 开头的 MariaDB dump（真命中）
chunked_zip    chunked 传输的真 zip（真命中）
```

一键对照（原版 vs 新版，需先 `git show HEAD:ihoneyBakFileScan_Modify.py > tests/original.py`）：

```bash
python -m venv .venv && ./.venv/bin/pip install -r requirements.txt
./.venv/bin/python tests/run_matrix.py            # 全部场景
./.venv/bin/python tests/run_matrix.py clean      # 单个场景
```

> 注意：本地压测服务端必须关闭 Nagle（夹具已设 `disable_nagle_algorithm = True`），
> 否则 HTTP/1.1 下 body 的第二段写会等 ~40ms delayed ACK，看起来像客户端慢。

# 2. 使用方式

```Bash
  -h, --help            显示帮助
  -f, --url-file        批量 URL 文件（每行一个）
  -t, --thread          最大线程数（默认 20，建议 100-200）
  --connect-timeout     TCP 连接超时秒数（默认 3）
  --read-timeout        响应头/读取超时秒数（默认 10）
  --max-timeouts        单站候选请求超时超过该值后跳过该站（默认 10）
  -u, --url             单站点 URL
  -d, --dict-file       自定义文件名字典文件（追加到默认字典）
  -o, --output-file     输出结果文件（默认 result.txt）
  -p, --proxy           代理（如 socks5://127.0.0.1:1080 或 socks5h://user:pass@host:port）
  --no-head             跳过 HEAD 预检，候选全部使用 GET 请求（更快，流量更大）
  --delay               每个候选请求前的延迟秒数（默认 0）
  --resume              断点续扫：跳过状态文件中已完成的站点
  --site-workers        同时扫描的站点数（默认 1）
  --loose               放宽判定（命中更多，误报更多）
  --reject-log FILE     把每条被丢弃的候选与原因写入文件（排障/调参用）
  --jsonl FILE          命中同时写 JSON Lines（url/size/verify/content_type）
  --no-retry            关闭连接层 1 次重试

# 批量扫描
python3 ihoneyBakFileScan_Modify.py -t 150 -f targets.txt -o leaks.txt

# 批量扫描 + 超时控制
python3 ihoneyBakFileScan_Modify.py -t 100 --connect-timeout 3 --read-timeout 10 --max-timeouts 10 -f targets.txt -o leaks.txt

# 单站点 + 代理 + 自定义字典
python3 ihoneyBakFileScan_Modify.py -u https://target.com -t 100 -p socks5h://127.0.0.1:1080 -d mydict.txt -o result.txt

# 纯 GET 模式（不支持 HEAD 的站点会自动切换为纯 GET，也可手动强制）
python3 ihoneyBakFileScan_Modify.py -u https://target.com -t 100 --no-head -o result.txt

# 断点续扫（中断后重新执行，已完成站点自动跳过，结果自动去重）
python3 ihoneyBakFileScan_Modify.py -t 150 -f targets.txt -o result.txt --resume
```


# 3. 更新历史

2026（准确性优先版）：命中强制魔数/特征验证、三后缀软 404 指纹、同后缀负样本、Content-Encoding 解压复检、多站点并行、UA 池化提速

2026：新增断点续扫（--resume）、--no-head 纯 GET 模式、--delay 限速、魔数兜底检测、候选优先级排序

2026：fake-useragent\humanize\tqdm by Grok

2023.4.19：添加代理支持（socks5/http）

2022.9.15：更改扫描逻辑，修复大列表内存占用过大（逐站点处理）

2022.6.22：增加结果写入、域名规则、随机 UA（原 fake_headers）、线程池修复死锁

2022.2.8：增加 fuzz 规则、hurry.filesize、大小判断、多线程

# 4. 注意事项

仅限合法授权测试使用，严禁非法扫描。
