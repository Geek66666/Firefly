---
title: 微信服务号：扫码关注即注册登录 + 主动消息通知接入
published: 2026-12-11
description: 用带场景值的参数二维码实现「扫码关注即注册/绑定/登录」，以及模板消息/订阅通知/客服消息/群发四条通知通道的选型与避坑
image: ./covers/cover15.webp
tags: [微信公众号, 服务号, 后端开发]
category: 软件开发
draft: false
---

# 微信服务号：扫码关注即注册登录 + 主动消息通知接入

最近给自己的服务做微信接入，要解决两个问题：

1. **让用户扫网站上的一个二维码，关注服务号的同时，就在我的系统里完成注册、绑定与登录**——用户全程不用填任何表单；
2. **向已关注的用户主动下发消息通知**（订单、审核、告警这类）。

查了 2026 年 12 月现行的微信官方文档，把结论整理成这篇。先说结论：登录用「**带场景值的参数二维码 + 关注事件推送**」这个官方原生组合；通知以**模板消息**为主力、**订阅通知**为合规演进方向、客服消息只做交互后兜底、群发别当通知用。

## 一、事前配置：服务号后台要配什么

所有"登录失败/消息发不出"类问题几乎都出在这一节，先配置再开发。登录「[微信公众平台](https://mp.weixin.qq.com)」后台：

- **AppID / AppSecret**：「设置与开发 → 基本配置」。Secret 只保存在服务端，不落前端。
- **IP 白名单**：同一页面把服务器出口 IP 加白，否则调 `cgi-bin/token` 直接报 `40164`。
- **网页授权域名**：「设置与开发 → 功能设置」。填**全域名**字符串（不带协议头和路径），网页授权（OAuth2）回调必须落在这个域名下。
- **JS 安全域名**：网页里要用 JS-SDK / 开放标签时必须配，认证服务号最多 5 个。
- **服务器配置**：「设置与开发 → 基本配置」启用，填 URL / Token / EncodingAESKey——**扫码关注方案的关注事件、模板消息送达回执都推到这里**，是本文方案的核心依赖。
- **生成带参数的二维码**：「设置与开发 → 接口权限」确认可用，这是扫码方案的核心入口，要求认证服务号。
- **功能插件**：模板消息与订阅通知在「添加功能插件」开通；订阅通知还要申请行业类目（每号最多 5 个，每月可改 5 次）。
- **绑定开放平台（可选）**：需要 unionid 打通多端身份时，到 [open.weixin.qq.com](https://open.weixin.qq.com)「管理中心 → 公众账号 → 绑定公众号」用管理员微信扫码授权。

> **两类 access_token，不要混用**：`cgi-bin/token` 取的**基础 access_token**（调模板消息、客服消息等所有服务端接口）和 OAuth `code` 换的**网页授权 access_token**（只用于拉用户信息），有效期都约 7200 秒但互不通用。

## 二、核心：扫一个码，关注、注册、绑定、登录一次完成

### 2.1 原理：带场景值的参数二维码

先分清两个身份标识：

| 标识 | 唯一范围 | 如何获得 |
| --- | --- | --- |
| `openid` | 用户 × 单个应用 | 关注事件 / 网页授权都有 |
| `unionid` | 用户 × 同一开放平台账号下所有应用 | 服务号绑定开放平台后，网页授权 `snsapi_userinfo` 或 `cgi-bin/user/info` 返回 |

方案一句话：**网站展示一个携带"场景值"（scene）的专属二维码 → 用户扫码关注服务号 → 微信立刻把「关注事件 + openid + 场景值」推送到你的服务器 → 你据此完成注册/绑定，并把网站上的登录状态置为成功**。场景值就是"网站这次登录会话"与"微信关注事件"之间的关联键。

完整时序如下（10 步）：

![图2 · 扫码关注即注册/登录时序](image-51.png)

### 2.2 第一步：生成场景码并展示

```json
// POST https://api.weixin.qq.com/cgi-bin/qrcode/create?access_token=ACCESS_TOKEN
{
  "action_name": "QR_STR_SCENE",       // 临时字符串场景码
  "expire_seconds": 1800,              // 临时码最长 30 天
  "action_info": { "scene": { "scene_str": "随机串" } }
}
// → { "ticket": "…" }
```

二维码图片直接内嵌网页，这个接口无需鉴权：

```html
<img src="https://mp.weixin.qq.com/cgi-bin/showqrcode?ticket=TICKET" />
```

服务端在生成时先落一条「待登录会话」：`scene ↔ 会话ID，状态 pending`。

> **注意用临时码（QR_STR_SCENE）**，别用永久码 `QR_LIMIT_*` 做登录场景——永久码每个账号上限约 10 万个，用完就没了。

### 2.3 第二步：接收关注事件

用户扫码关注后，微信把事件推送到「服务器配置」里填的 URL（XML 格式，开了加密模式要先解密）：

```xml
<xml>
  <ToUserName><![CDATA[公众号原始ID]]></ToUserName>
  <FromUserName><![CDATA[OPENID]]></FromUserName>
  <MsgType><![CDATA[event]]></MsgType>
  <Event><![CDATA[subscribe]]></Event>
  <EventKey><![CDATA[qrscene_场景值]]></EventKey>
  <Ticket><![CDATA[TICKET]]></Ticket>
</xml>
```

两条规则必须记住：

- **未关注用户**扫码并关注 → 推 `subscribe` 事件，`EventKey` 带 **`qrscene_` 前缀**，取值时要去掉前缀；
- **已关注用户**扫带参码 → 推 `SCAN` 事件，`EventKey` **无前缀**，语义是"老用户扫了你的码"——直接当登录处理。

微信 5 秒收不到响应会重试（最多 3 次），所以事件处理必须幂等。

### 2.4 第三步：事件处理与前端轮询

服务端收到事件后的处理要点：

1. **校验场景值**：查「待登录会话」，不存在或已消费直接忽略——防止旧码重放；
2. **注册 / 登录**：查 `user_binding` 表（见 2.5）——openid 命中即登录老账号；未命中则创建新账号并写入绑定表，**注册就此完成**；
3. **幂等 + 异步**：场景值标记已消费；建档、发通知等耗时逻辑丢异步队列，先在 5 秒内响应微信（回空串或一条被动欢迎文本）；
4. **闭环触达**：被动回复 / 客服消息发一条"登录成功"欢迎语（带链接）——关注这个交互会把 48 小时客服窗口打开；
5. **前端轮询**：登录页对 `/qr/status?scene=…` 每 1~2 秒轮询（或 WebSocket），状态变「已登录」后端 Set-Cookie，跳进业务页。

### 2.5 绑定与账号落地

一张映射表驱动"登录 / 注册 / 绑定 / 解绑"四种行为，建议以**自有 user_id 为主键**，微信身份只做绑定键：

```sql
user_binding
  user_id      BIGINT,      -- 自有账号主键
  channel      VARCHAR(16), -- 'wxa_mp' 服务号（可扩展小程序/网站应用）
  appid        VARCHAR(32),
  openid       VARCHAR(64),
  unionid      VARCHAR(64), -- 可空；单端场景可先留空
  bound_at     DATETIME,
  UNIQUE (channel, openid),      -- 一个微信身份只绑一个自有账号
  INDEX (unionid)
```

- **登录**：绑定表命中 openid → 签发自有会话（JWT / Session），与微信 token 生命周期解耦；
- **注册**：未命中 → 用 openid 创建新账号并写绑定表；
- **绑定**：已登录自有账号的前提下再扫一次码，写入新的微信身份。**防串号**：写入前检查该 openid 是否已被其他 user_id 绑定，已绑定则要求先解绑；
- **解绑**：删除对应行，注意至少保留一种登录方式。

> **unionid 打通**：AppID 不变 → openid 不变；绑定的开放平台账号不变 → unionid 不变。关注事件本身只给 openid，要 unionid 需绑定开放平台后调 `cgi-bin/user/info`。注意该接口 **2021-12-27 起不再返回头像和昵称**，要资料请引导用户走网页授权（见 2.6）。

### 2.6 配合网页授权：静默登录与资料补全

扫码方案已覆盖注册与首次登录，网页授权（OAuth2）只补两个场景：

| | `snsapi_base` | `snsapi_userinfo` |
| --- | --- | --- |
| 授权方式 | 静默授权，用户无感知 | 弹出授权页，需手动同意 |
| 拿到的信息 | 仅 openid | openid + unionid；再调 `sns/userinfo` 得昵称、头像 |
| 适用场景 | 从欢迎消息点进 H5，恢复登录态 | 首次建档、补 unionid 与资料 |

```text
# 授权链接（参数顺序不可调换；必须带 #wechat_redirect）
https://open.weixin.qq.com/connect/oauth2/authorize
  ?appid=APPID&redirect_uri=REDIRECT_URI(urlencode)
  &response_type=code&scope=snsapi_userinfo
  &state=STATE#wechat_redirect

# code 换网页授权 access_token（code 一次性，5 分钟过期，服务端调用）
GET https://api.weixin.qq.com/sns/oauth2/access_token
  ?appid=APPID&secret=SECRET&code=CODE&grant_type=authorization_code
# → { access_token, refresh_token, openid, unionid?, is_snapshotuser }

# 拉取用户信息（昵称 / 头像 / unionid）
GET https://api.weixin.qq.com/sns/userinfo
  ?access_token=ACCESS_TOKEN&openid=OPENID&lang=zh_CN
```

两个高频错误：`10003 redirect_uri 域名与后台配置不一致`（域名必须是后台配置的全域名，建议 https）；`10005 没有 scope 权限`（要求认证服务号）。另外不规范使用授权会触发"快照页模式"（返回 `is_snapshotuser:1` 的虚拟账号），拿不到真实身份。

## 三、主动消息通知：四条通道怎么选

"主动推送"在微信里是被严格管制的，每条通道都有前提、额度与时间窗口：

| 通道 | 前提 / 主动性 | 额度与窗口 | 适合场景 |
| --- | --- | --- | --- |
| **模板消息** `template/send` | 认证服务号，**无需订阅**；禁止营销 | 日上限 10 万次（粉丝超 10W/100W/1000W 档自动提升）；类目 ≤5 个、月改 5 次；模板 ≤25 个 | 订单、审核、动账等**服务通知主力** |
| **订阅通知** `subscribe/bizsend` | 用户须先在图文/网页中**主动订阅** | 一次性：订阅一次发一条（不限时）；长期：可多次，仅政务民生、医疗类目 | 合规演进方向；已关注下发号内，未关注下发"服务通知" |
| **客服消息** `custom/send` | 交互后解锁窗口 | 用户发消息：**5 条 / 48 小时**；点菜单/关注/扫码：各 **3 条 / 1 分钟** | 人工客服应答、交互后即时引导，**别当通知主通道** |
| **群发** `mass/sendall` | 主动群发，`is_to_all=true` 进历史消息 | 每用户**每月最多 4 条**；接口每分钟 60 次 | 运营广播（公告、月报），非系统通知 |

### 3.1 发送模板消息（主力通道）

```json
// POST https://api.weixin.qq.com/cgi-bin/message/template/send?access_token=ACCESS_TOKEN
{
  "touser": "OPENID",
  "template_id": "TEMPLATE_ID",
  "url": "https://your.site/orders/123",       // 与 miniprogram 二选一，都填优先小程序
  "miniprogram": { "appid": "wx…", "pagepath": "pages/order?id=123" },
  "client_msg_id": "MSG_000001",               // 防重：同 openid+id 10 分钟内只发一条
  "data": {
    "thing1":  { "value": "广州至北京" },        // thing ≤ 20 字符
    "amount2": { "value": "￥100" },            // amount：币种符 + 10 位内数字
    "time3":   { "value": "2025-11-29 10:00" }, // time：HH:MM / HH:MM:SS
    "phrase4": { "value": "已出票" }            // phrase：≤ 5 个纯汉字
  }
}
// → { "errcode": 0, "errmsg": "ok", "msgid": 200228332 }
// 参数格式错误 → 47003；营销内容 → 40249；模板被限制下发 → 43116
```

模板参数是**强类型校验**（`thing` ≤20 字符、`phrase` ≤5 纯汉字、`amount` 1 币种符+10 位数字……），发送前先做长度裁剪，否则直接 `47003` 拒发。

### 3.2 发送链路要点

1. **取凭证**：从中控取 access_token（统一获取、缓存、按 `expires_in` 提前刷新；刷新期 5 分钟内新老 token 并存）；
2. **选通道**：有 openid 且无需即时确认 → 模板消息 / 订阅通知；处于客服窗口 → 客服消息兜底；都不满足 → 引导订阅后走订阅通知，或降级短信；
3. **防重**：同一业务事件带同一 `client_msg_id`；
4. **闭环**：微信把送达结果 `TEMPLATESENDJOBFINISH` 事件 POST 到服务器配置 URL——`success` / `failed:user block`（用户拒收）/ `failed: system failed`。失败重试一次后降级，拒收名单及时移出推送。

订阅通知的使用链路：开通插件 → 申请类目 → 公共模板库选模板（`/wxaapi/newtmpl/*`）→ 图文组件或网页开放标签让用户点订阅 → `POST /cgi-bin/message/subscribe/bizsend` 发送。

## 四、十二个最容易踩的坑

1. **access_token 必须中控化**：重复获取会使上一次的 token 失效，所有业务服务器从中控取；
2. **IP 白名单**：`40164`；未加白触发管理员确认（`89503`），拒绝两次 24h 内封禁该 IP；
3. **redirect_uri 三件事**：域名与后台一致（`10003`）、参数顺序不可换（正则强匹配）、必须带 `#wechat_redirect` 且 urlencode + https；
4. **参数二维码两类事件都要处理**：未关注推 `subscribe`（`qrscene_` 前缀），已关注推 `SCAN`（无前缀）；场景值用后即焚，防旧码重放和 5 秒重试导致的重复注册；
5. **code 一次性**：5 分钟过期只能换一次 token，重试要重新授权，不能重放 code；
6. **分清两种 token**：基础 token（服务端接口）/ 网页授权 token（拉用户信息），混用是登录态错乱的常见根因；
7. **unionid 不是默认就有**：必须绑定开放平台，且 `snsapi_base` 静默路径拿不到；
8. **模板参数强类型校验**：超长或格式不对直接 `47003` 拒发；
9. **营销内容拦截**：`40249` 禁止营销，`43116` 模板被限制下发，促销内容走图文或群发；
10. **客服消息窗口极短**：点菜单/关注/扫码只给 3 条 / **1 分钟**，异步业务别指望它；
11. **服务号群发每月 4 条是硬限制**：接口与后台群发合并计数，超出对该用户发送失败；
12. **快照页模式**：不规范使用 `snsapi_userinfo` 会返回 `is_snapshotuser:1` 的虚拟账号，发现后要重新走规范授权。

## 五、参考文档

全部结论取自以下微信官方文档的现行线上版本：

- [生成带参数的二维码](https://developers.weixin.qq.com/doc/service/api/qrcode/qrcodes/api_createqrcode.html)（场景码、ticket）
- [获取用户基本信息](https://developers.weixin.qq.com/doc/service/api/usermanage/userinfo/api_userinfo.html)（关注后取 unionid）
- [网页授权](https://developers.weixin.qq.com/doc/offiaccount/OA_Web_Apps/Wechat_webpage_authorization.html)（授权链接、scope、code、unionid 返回条件）
- [获取 access_token 与 IP 白名单](https://developers.weixin.qq.com/doc/offiaccount/Basic_Information/Get_access_token.html)
- [UnionID 机制](https://developers.weixin.qq.com/doc/offiaccount/User_Management/Get_users_basic_information_UnionID.html)
- [模板消息](https://developers.weixin.qq.com/doc/service/guide/product/template_message/Template_Message_Interface.html) / [发送模板消息](https://developers.weixin.qq.com/doc/service/api/notify/template/api_sendtemplatemessage.md)
- [订阅通知介绍](https://developers.weixin.qq.com/doc/service/guide/product/subscription_messages/intro.html) / [发送订阅通知](https://developers.weixin.qq.com/doc/service/api/notify/notify/api_sendnewsubscribemsg.md)
- [客服消息介绍](https://developers.weixin.qq.com/doc/service/guide/product/kf/intro.html) / [发送客服消息](https://developers.weixin.qq.com/doc/service/api/customer/message/api_sendcustommessage.md)
- [群发消息](https://developers.weixin.qq.com/doc/service/guide/product/message/Batch_Sends.html)
