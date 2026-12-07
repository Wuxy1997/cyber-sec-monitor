# SecPulse 安全脉搏 — 全球数据安全与网络漏洞实时监控看板

一个**零外部依赖、纯静态架构**的网络安全、漏洞通告与数据泄露态势监控网站。专为托管在 **GitHub Pages**（包括与已有个人主页并存的独立仓库子路径）而设计。

## ✨ 核心特性

1. **四大领域 16 个权威数据源全量覆盖**：
   - **🏛️ 官方漏洞库与通告**：CISA KEV（美国官方在野利用漏洞目录，并自动交叉标记全站所有涉及在野利用的 CVE）、NIST NVD 官方漏洞库（含 CVSS 评分与向量）、GitHub Security Advisories (GHSA)、Trend Micro Zero Day Initiative (ZDI)。
   - **🌍 国际安全媒体**：The Hacker News、BleepingComputer、Krebs on Security、Dark Reading、SANS Internet Storm Center。
   - **🇨🇳 国内安全社区与开源情报**：OSCS 开源安全情报中心（含公开 PoC/EXP 标记）、先知安全技术社区（阿里云）、安全客 Anquanke、Seebug Paper（知道创宇）。
   - **🔓 数据泄露与合规监管动态**：Have I Been Pwned 全球泄露通报库、Ransomware.live 全球勒索软件受害组织实时追踪、DataBreaches.net，并自动识别全站涉及数据泄露/勒索/GDPR/合规通报的资讯进行双归类。
2. **多维度实时筛选与检索**：
   - 按风险等级（🔥 在野利用 KEV / 严重 Critical / 高危 High / 中危 Medium / 资讯 Info）快速过滤
   - 按分类、具体来源、发布时间范围（24h / 3天 / 7天 / 30天）、热门技术标签（0-Day、RCE、公开 PoC、勒索软件、AI 安全等）一键切换
   - 支持按 `/` 快捷键聚焦搜索框，实时检索 CVE 编号、厂商/组件名、标题或摘要
   - 支持本地收藏夹（`localStorage` 持久化）、深浅色主题切换、卡片/紧凑列表视图切换、一键导出筛选结果 CSV、右侧滑出式漏洞详情抽屉（直达 NVD 与 CVE.org）
3. **无后端成本 + GitHub Actions 自动定时构建**：
   - 采集脚本 `scripts/fetch_feeds.py` 仅使用 Python 3 标准库（无需 `pip install` 任何第三方包），每 2 小时自动抓取并发布到 GitHub Pages，且不会向 Git 仓库刷屏提交历史记录。

---

## 🚀 如何与你现有的 GitHub Pages 个人网站并存部署？

即使你已经有了一个 `<你的用户名>.github.io` 个人网站，GitHub 也允许你为**任意数量的新仓库**单独开启 **Project Pages**，互不干扰：

1. 登录 GitHub，点击右上角 **New repository** 新建一个公开仓库，例如命名为 `cyber-sec-monitor`（**不要**改你原来的 `<用户名>.github.io` 仓库）。
2. 将本项目目录（`d:\science\cyber-sec-monitor`）下的所有文件推送到该新仓库的 `main` 分支：
   ```bash
   cd d:\science\cyber-sec-monitor
   git init
   git add .
   git commit -m "feat: initial SecPulse security monitor"
   git branch -M main
   git remote add origin https://github.com/<你的用户名>/cyber-sec-monitor.git
   git push -u origin main
   ```
3. 打开该新仓库的 **Settings** → 左侧菜单点击 **Pages**：
   - 在 **Build and deployment** -> **Source** 下拉框中，选择 **`GitHub Actions`**（不要选 Deploy from a branch）。
4. 切换到仓库顶部的 **Actions** 标签页：
   - 你会看到 `Update Security Feeds & Deploy GitHub Pages` 工作流正在运行（也可点击右侧 **Run workflow** 手动立即触发）。
   - 约 30 秒运行完成后，你的安全监控站就会正式上线在：
     `https://<你的用户名>.github.io/cyber-sec-monitor/`
   - 之后 GitHub Actions 会**每 2 小时自动抓取最新漏洞和新闻并刷新页面**，而你原来的 `https://<你的用户名>.github.io/` 个人网站完全不受任何影响！

---

## 💻 本地运行与手动刷新

在 Windows 本地电脑上无需安装额外依赖：
- **本地启动网页预览**：双击运行 `start_local.bat`，自动打开浏览器访问 `http://localhost:8765`。
- **本地立即重新抓取最新数据**：双击运行 `refresh_feeds.bat`，更新 `data/feeds.json` 后刷新浏览器即可。
