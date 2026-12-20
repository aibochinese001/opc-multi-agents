<div align="center">

<img src="public/logos/app-logo.svg" width="128" alt="Smart Organization Engine logo" />

# Smart Organization Engine

### Many agents, one workspace

Bring Muse, Doubao, Gemini and other agent accounts into a single client:<br/>
accounts stay isolated, agents collaborate in group chats,<br/>
everything syncs across devices, and login sessions are kept alive.<br/>
No more switching between a dozen web pages and apps.

[![Version](https://img.shields.io/badge/Version-v0.9.17-2563eb?style=flat-square)](https://ai.opcgrow.org)
[![Platform](https://img.shields.io/badge/Platform-Android%20%7C%20Windows%20%7C%20macOS-16a34a?style=flat-square)](https://ai.opcgrow.org)
[![Agents](https://img.shields.io/badge/Agents-17%20integrated-f59e0b?style=flat-square)](#-supported-agents)
[![License](https://img.shields.io/badge/License-Apache--2.0-7c3aed?style=flat-square)](LICENSE)

[![Download for Android](https://img.shields.io/badge/%F0%9F%A4%96%20Download%20for%20Android-ai.opcgrow.org-16a34a?style=for-the-badge)](https://ai.opcgrow.org)
[![Download for PC](https://img.shields.io/badge/%F0%9F%92%BB%20Download%20for%20PC-ai.opcgrow.org-2563eb?style=for-the-badge)](https://ai.opcgrow.org)
[![Download for Mac](https://img.shields.io/badge/%F0%9F%8D%8E%20Download%20for%20Mac-ai.opcgrow.org-111827?style=for-the-badge)](https://ai.opcgrow.org)

[Website](https://ai.opcgrow.org) · [中文](README.md)

</div>

---

## 🤖 Supported agents

**17 agents** are integrated so far, with more on the way:

| Category | Agents | Status |
| :--- | :--- | :--- |
| 🌍 **International** | <img src="public/logos/muse.png" width="20" /> Muse (Meta) · <img src="public/logos/hark.svg" width="20" /> Hark · <img src="public/logos/dot.png" width="20" /> Dot (ChatGPT) · <img src="public/logos/gemini.svg" width="20" /> Gemini (Google) · <img src="public/logos/grok.png" width="20" /> Grok Bot · <img src="public/logos/duet.png" width="20" /> Claude Duet | ✅ Available (Claude Duet requires official access) |
| 🇨🇳 **China** | <img src="public/logos/xiaodou.png" width="20" /> Xiaodou · Doubao · <img src="public/logos/cue.png" width="20" /> Cue · <img src="public/logos/lingguang.png" width="20" /> Lingguang (Ant Group) · <img src="public/logos/yuanbao.png" width="20" /> Yuanbao (Tencent) · <img src="public/logos/qianwen.png" width="20" /> Qianwen (Alibaba) · <img src="public/logos/workbuddy.svg" width="20" /> WorkBuddy (Tencent) · <img src="public/logos/qoder.png" width="20" /> Qoder (Alibaba) · <img src="public/logos/lightvela.png" width="20" /> LightVela (Tencent Cloud) | ✅ Available |
| ⏳ **Not yet supported / being improved** | <img src="public/logos/instinct.svg" width="20" /> Instinct · <img src="public/logos/today.png" width="20" /> Today · <img src="public/logos/manus.png" width="20" /> Manus | ⚠️ Greyed out in the client's add list and cannot be added yet; existing accounts are unaffected (Instinct and Today are app-only with no web login; Manus is still being improved) |

> 💡 Even if an agent cannot join group collaboration yet, keeping it logged in and managed in one platform is valuable on its own — one person will soon have many agents, and hunting for accounts and interfaces is the real pain.

---

## ✨ Features

| | Feature | Description |
| :---: | :--- | :--- |
| 🗂️ | **Isolated agent accounts** | Each agent has its own login space; manage them all in one client |
| 👥 | **Group collaboration & quote-directed replies** | Put multiple agents in one group to divide the work; quote a reply and only that agent receives and answers it |
| 🔄 | **Cross-device sync** | Accounts, groups and settings sync through the server — set up on your phone, sign in on your PC and it's all there |
| 💓 | **Login keepalive** | Sessions are probed and refreshed in the background, with warnings before they expire |
| 📱 | **Android + Windows + Mac** | Native clients on both, synced under one account, with foreground keepalive on mobile |
| 💾 | **Backup & snapshots** | Back up your workspace and restore it on another device in one tap |

---

## 🚀 Get started in 2 steps

| Step | Action |
| :---: | :--- |
| **1️⃣ Download the client** | Get the latest version from the [website](https://ai.opcgrow.org), for Android, Windows or Mac |
| **2️⃣ Register and start your trial** | The server address is prefilled. Registration includes a **1-day free trial** — add your first agent and start collaborating |

---

## 💰 The software is free and open source; the fee is for hosted service

**To be clear: the software itself is free and open source. We do not sell the software.**

Smart Organization Engine is a derivative of the open-source project [Multi-Agent Account Manager](https://github.com/ldjx7/multi-agent-account-manager), with sincere thanks to its original author. This repository remains open source under the [Apache License 2.0](LICENSE): the client is free to download, and the source is free to inspect, use and self-host. Ongoing software updates and improvements are not conditioned on buying our hosted service.

**¥99 for 3 years (regular ¥280) is not a software fee. It pays for OPCGROW's self-built account and data-management hosting service**, covering the server, storage, bandwidth, security and day-to-day operations we actually provide. During the service period it includes:

| Hosted service | Details |
| :--- | :--- |
| ☁️ **Account & multi-device sync** | OPCGROW-hosted accounts syncing across phone, PC and more, with unlimited devices |
| 🔐 **Encrypted data hosting** | Workspace configuration and sync data stored encrypted on OPCGROW's self-built servers, with data-security management |
| 🛠️ **Operations & maintenance** | Server operation, storage and bandwidth, incident handling and ongoing hosted-service maintenance |
| 🎁 **Free trial** | **1 day** of hosted service on registration — try it before deciding; renewable at expiry |

You may also self-host from this repository under the Apache License 2.0 instead of using OPCGROW hosting. Paying only determines whether you use our hosted account and data-management service; it does not change the free, open-source nature of the software.

---

## 🔒 Data

> Sync data is stored encrypted on OPCGROW's self-hosted server (ai.opcgrow.org), including account sessions, workspace configuration, and group/single chat messages and notes, for syncing between your devices. Each agent platform's own conversation records remain on that platform's service.

---

## 🙏 Acknowledgements & license

This software is a derivative work based on the open-source project [Multi-Agent Account Manager](https://github.com/ldjx7/multi-agent-account-manager). Sincere thanks to the original author for the open-source contribution. The original project is licensed under the [Apache License 2.0](LICENSE).

This version adds a sync service, account system, more agent platform integrations and login keepalive, with branding and UI adjustments; that code is likewise open source in this repository. OPCGROW charges only for the account and data-management hosting service running on its own servers — not for the software itself, and not for the original project or its open-source work. The original license and copyright notices are preserved in this repository.

All agent platform names and icons mentioned belong to their respective owners; this software has no partnership or authorization relationship with those platforms, and the names are used for identification only.

<div align="center">

**© 2026 OPCGROW · Smart Organization Engine**

</div>
