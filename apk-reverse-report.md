# fanqie.apk 静态逆向对照报告

- 来源：Maicy 本机 `G:\GD-dl\Programs\fanqie.apk`，SSH 拷至 `~/workspace/fanqie-apk/fanqie.apk`
- 大小 153,523,611 B，SHA256 `46f29f25c1c075e87ca808fbf1a5cf6434023ce4236b35f7e3df2e897e8ed247`
- 包名 `com.dragon.read`，版本 **7.4.7.32 / 74732**（我们画像最高 7.4.5.32/74532），minSdk 21、targetSdk 35
- 26 个 dex（未加固壳迹象，字符串明文），780 Activity / 201 Service
- 方法：androguard 解析 Manifest + dex strings 抽路径（962 条 `reading/*`），对照 origin/master `ef4e302` 代码中 61 条上游 `reading/*` 路径与 API.md 80 路径。只静态、未运行、未抄代码，只取接口事实。
- 主机字符串：`api.fqnovel.com` 最多，其次 `api5-normal-sinfonlinea`；我们已用 a/b/c 三机。

## 我们没做、值得做的（排序）

### P1 账号只读/同步类（与既有规划重合，APK 证实路径存在）
1. **书签**：`reading/reader/bookmark/list|add|del|del_book|personal_list|sync/` —— 规划中「划线/书签」三件套之一，路径齐全。
2. **划线历史**：`reading/bookapi/excerpt/history/`（我们只有按书 `excerpt/list`）；`excerpt_page/`。
3. **追更**：`reading/bookapi/chase_book/list|update/`、`bookshelf/chase_book/`。
4. **书架辅助**：`bookshelf/check|panel_info|snack_bar|banner|recommend/`、`bookshelf/topping/report/`（我们有 topping/get）、`/bookshelf/count|exist`。
5. **阅读进度更多面**：`read_progress/recent|read_item_list|sync|upload/`、`read_history/update/`（我们有 get/list）。
6. **用户信息/VIP**：`/api/novel/account/v1/info/`、`/api/novel/account/v1/vip/info/`、`reading/user/profile/get/`（我们有 basic_info/get）。
7. **设置同步**：`reader_settings/load|upload/`、`audio_settings/load|upload/`、`user/preference/info|set/`、`preference_settings/get_labels|set_profile/`。
8. **订阅/催更**：`user/subscribe/list|delete/`、`ugc/urge_update/get|add/`。
9. **本地书云同步**：`bookshelf/local_book/list|update/`、`bookapi/local_book/check|upload`、`upload/local_book/`。
10. **短剧书架**：`bookshelf/video/list|info|update/`、`bookapi/video/episode/add|del/`、`video/series/upsert/`、`video/user/get/`。

#### P1 按紧急度再分类（2026-12-26）

分档标准：自托管阅读/同步的实际收益（尤其 fanqie-mp4 设备端）、是否既有规划、只读低风险优先、写面与账号风险靠后。同一项内只读面与写面分开看。

**紧急（先做，只读、收益直接）**
- **书签 list/personal_list**（#1 只读面）：规划三件套之一，阅读器刚需，纯只读。
- **划线历史 excerpt/history**（#2）：三件套之一，我们只有按书 list，跨书历史是缺口，纯只读。
- **用户信息/VIP info**（#6 只读面）：三件套之一；还能给 Cookie 探测/管理页提供账号身份与会员状态，判断付费章可用性。
- **阅读进度 recent/read_item_list**（#5 只读面）：多端续读定位，设备端同步直接受益；我们已有 get/list，补 recent 是小步。

**重要（紧随其后）**
- **追更 chase_book list**（#3 只读面）：追更列表是书架核心视图之一，只读；update 写面缓做。
- **书架 check/count/exist/panel_info**（#4 只读面）：书架状态判断与计数，配合 count 防截断；banner/snack_bar/recommend 是运营位，不做。
- **设置同步 load 面**（#7 只读面）：reader/audio settings load 让多端阅读偏好一致；upload/set 写面缓做。
- **订阅 list**（#8 只读面）：订阅关系只读查看；delete/催更 add 是写面，缓做。

**可缓（写面、边缘或风险高）**
- **书签 add/del/sync、进度 sync/upload、设置 upload/set、追更 update、订阅 delete、催更**：全是账号写面，须逐项合规校验+真实写测试+恢复，收益不如只读面急。
- **本地书云同步**（#9）：涉及文件上传/云存储，体积与合规面大，自托管定位下收益低。
- **短剧书架**（#10）：设备端明确不碰短剧，服务端短剧已有取流，书架同步非刚需。
- **topping/report、preference 标签画像**（#4/#7 部分）：运营/画像类，与阅读功能无关。

### P2 内容发现/阅读增强
11. **AI 搜索**：`reading/ai_search_stream/*`（common/conversation_info/get_latest_messages/post_chat_event 等 8 条）、`ai_answer_card_stream/`、`bookapi/ai_dict/guess_your_query|content_feedback/`。
12. **搜索增强**：`search/full_content|reader_content|after_read|hot-tag|topic/suggest|vision|baike_landing|user-info/`（我们有 tab/cue/suggest/hot/rank_list）。
13. **分类/榜单**：`category/list|newbooklist|newlist/`、`category_daily_ranklist/`、`ranklist/random|sequence/`、`detail/rank/`、`new_category/landing|cell|video/info/`。
14. **书单**：`category/booklist/`、`ugc/booklist/get/`、`bookapi/booklist/add|info/update|relation/update/`。
15. **书籍辅助**：`bookapi/book_update/query/`、`book_extra/`、`last_page/detail/`、`good_comment/book/`、`widgets/book/`、`bookname/`、`detail/related_book/`。
16. **漫画增强**：`comic_tab/comic_detail/`、`reader/comic/conf/`、`reader/multi_full_image/`、`reader/book/recommend_comic/`。
17. **听书/TTS**：`bookapi/audio/batch_play|playurl/`、`reader/ttsinfo/`、`media/streamtts/item|template/`、`reader/font/get|get_font_types/`。
18. **阅读器工具**：`reader/annotation/query_dictionary|get_bookcard/`（词典）、`reader/book/highlight/`、`reader/book/chapter/correction/`、`reader/feedback/typo/`、`item/content/unlock/`、`permission/read_end/`。
19. **互动小说**：`bookapi/interact_novel/list|conf|multi_info/`、`interactive/series/*`（point/backpack/progress）。
20. **短剧增强**：`video_tab/continue_watch_ab|video_recommend_book/`、`reader/related_video/`、`bookapi/feedback/video_info/`。

### P3 社区/消息（量大、与定位较远）
21. **社区**：`ugc/forum/detail|square|top_list/`、`ugc/topic/list|content|get_by_tag/`、`ugc/postdata/list|add|comment/`、`ugc/idea/list/`（我们有 idea/comment_list）、`ugc/general/follow|multi_follow/`、`ugc/fan_rank/*`、`ugc/praise/*`（打赏）。
22. **消息**：`reading/msgapi/*` 约 15 条（getnotification/getnewmsgcount/notifylist 等）。
23. **活动**：`novel/reading/activity_api/*`（annual_report/rank/voting 等）、`reading/activity/list/`。

### 不建议做
广告（api/ad、commerceapi 大部分）、电商/商城、支付/VIP 下单（tradeapi）、金币任务、游戏中心、passport 登录全家（我们走网页 Cookie）、IM 私聊、直播（webcast）、推送（cloudpush）。

## 其它事实
- `reading/bookapi/multi-detail/` 仍在 APK 中（我们实测整面空响应已砍，APK 有路径≠匿名可用）。
- `reading/bookapi/directory/all_infos` 与我们 chapters/infos 一致。
- 版本已到 74732，画像升级（version_name/code、UA）可作为后续候选，需真实探测验证。
- native 库：libsscronet、libmetasec_ml（签名）、libttcrypto、libByteVC1_dec 等，与既有认知一致；未做 native 逆向。
