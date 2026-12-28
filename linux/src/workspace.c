#include "workspace.h"
#include <string.h>
#include <time.h>

typedef struct {
    sbl_workspace* ui;
    const sbl_presentation* state;
    const sbj *profile, *runtime;
    bool managed, online;
    sbj* doc;
} builder;

static const char* display(const char* name) {
    if (!name || !*name || strlen(name) > 256 || strpbrk(name, "@?#\r\n") ||
        strstr(name, "://") || strchr(name, '='))
        return "未命名";
    /* A label may be supplied by an imported subscription. Hide credential-like
     * names, as well as long opaque strings, even when no URL is present. */
    char* lower = g_ascii_strdown(name, -1);
    bool sensitive = strstr(lower, "bearer ") || strstr(lower, "password") ||
                     strstr(lower, "token") || strstr(lower, "secret");
    g_free(lower);
    int run = 0;
    for (const char* p = name; *p; ++p) {
        if (g_ascii_iscntrl(*p))
            return "未命名";
        run = g_ascii_isalnum(*p) || *p == '_' || *p == '-' ? run + 1 : 0;
        if (run >= 32)
            return "未命名";
    }
    return sensitive ? "未命名" : name;
}
static const char* friendly(builder* b, const char* tag) {
    if (!strcmp(tag, SBL_DEFAULT))
        return "默认策略";
    if (!strcmp(tag, SBL_DIRECT))
        return "直接连接";
    const char* name =
        b->state->names ? g_hash_table_lookup(b->state->names, tag) : NULL;
    return display(name ? name : tag);
}
static sbj* add(sbj* array, const char* label) {
    sbj* item = sbj_object();
    if (label)
        sbj_set_str(item, "label", label);
    sbj_arr_push(array, item);
    return item;
}
static sbj* section(builder* b, const char* title) {
    sbj* block = add(sbj_get_or_array(b->doc, "sections"), NULL);
    sbj_set_str(block, "title", title);
    return sbj_get_or_array(block, "items");
}
static void destroy_choice(gpointer data) {
    sbl_choice* c = data;
    g_free((char*)c->x);
    g_free((char*)c->y);
    g_free(c);
}
void sbl_workspace_free(sbl_workspace* ui) {
    g_clear_pointer(&ui->choices, g_hash_table_unref);
    g_clear_pointer(&ui->group, g_free);
    g_clear_pointer(&ui->profile, g_free);
    g_clear_pointer(&ui->probe, g_free);
    g_clear_pointer(&ui->delays, sbj_free);
}

/* Rebuild the allowlist for every snapshot. Include the profile and target,
 * so a late click cannot select a different node or change another profile. */
static void bind_choice(builder* b, sbj* item, sbl_choice c, bool enabled) {
    const char *x = c.x ? c.x : "", *y = c.y ? c.y : "";
    char* tuple =
        g_strdup_printf("%s|%d|%d|%d|%d|%zu:%s%s", b->ui->profile, b->ui->page, c.op,
                        c.action, c.number, strlen(x), x, y);
    char* id = g_compute_checksum_for_string(G_CHECKSUM_SHA256, tuple, -1);
    g_free(tuple);
    sbj_set_str(item, "id", id);
    if (!enabled || (b->state->busy && c.action != SBL_DISCONNECT)) {
        sbj_set_bool(item, "disabled", true);
        g_free(id);
        return;
    }
    sbl_choice* copy = g_new(sbl_choice, 1);
    *copy = c;
    copy->x = g_strdup(x);
    copy->y = g_strdup(y);
    g_hash_table_insert(b->ui->choices, id, copy);
}
static sbj* choice(builder* b, sbj* items, const char* label, sbl_choice c,
                   bool enabled) {
    sbj* item = add(items, label);
    bind_choice(b, item, c, enabled);
    return item;
}
static sbj* command(builder* b, sbj* items, const char* label, sbl_action act,
                    const char* x) {
    sbj* item = choice(b, items, label, (sbl_choice){.action = act, .x = x}, true);
    if (act == SBL_DELETE_PROFILE || act == SBL_DETACH ||
        act == SBL_REMOVE_SUBSCRIPTION)
        sbj_set_bool(item, "danger", true);
    return item;
}
static void stats(builder* b) {
    sbj* array = sbj_get_or_array(b->doc, "stats");
    sbj_set_str(add(array, "上传速率"), "value", b->state->up);
    sbj_set_str(add(array, "下载速率"), "value", b->state->down);
    sbj_set_str(add(array, "累计流量"), "value", b->state->total);
}
static void home(builder* b) {
    bool tun = b->state->tun;
    sbj *hero = sbj_get_or_object(b->doc, "hero"),
        *button = sbj_get_or_object(hero, "action");
    sbj_set_str(hero, "title",
                b->state->connecting ? "正在连接"
                : b->online          ? "已连接"
                                     : "未连接");
    sbj_set_str(hero, "tone",
                b->state->connecting ? "busy"
                : b->online          ? "good"
                                     : "neutral");
    if (b->online && !tun) {
        sbj_set(hero, "detail",
                sbj_str_take(
                    sb_asprintf("本机代理 · HTTP / SOCKS5 · 端口 %lld",
                                (long long)sbj_get_int(b->runtime, "proxy_port", 0))));
    } else
        sbj_set_str(hero, "detail",
                    tun ? "TUN · 当前用户流量" : "本机代理 · HTTP / SOCKS5");
    bool stop = b->online || b->state->connecting;
    sbj_set_str(button, "label",
                b->state->connecting ? "取消连接"
                : stop               ? "断开连接"
                                     : "连接");
    sbj_set_bool(button, "primary", true);
    bind_choice(
        b, button,
        (sbl_choice){.action = stop ? SBL_DISCONNECT : SBL_CONNECT, .number = tun},
        !b->state->busy || b->state->connecting);
    stats(b);
    sbj* items = section(b, "网络");
    sbj* mode =
        choice(b, items, "使用 TUN", (sbl_choice){.op = MODE, .number = !tun}, !stop);
    sbj_set_bool(mode, "checked", tun);
    sbj_set_str(mode, "detail", stop ? "断开后可更改连接方式" : "系统将请求管理员授权");
    if (b->online && !tun)
        command(b, items, "复制认证代理地址", SBL_COPY_PROXY, NULL);
    choice(b, items, "选择节点", (sbl_choice){.op = PAGE, .number = PROXIES}, true);
    choice(b, items, "路由测试", (sbl_choice){.op = PAGE, .number = TOOLS}, true);
    if (!b->managed && !sbj_arr_len(sbj_get(b->profile, "subscriptions")))
        choice(b, items, "添加订阅", (sbl_choice){.op = PAGE, .number = SUBSCRIPTIONS},
               true);
    if (b->managed)
        command(b, items, "同步配置", SBL_SYNC, NULL);
}
static void proxies(builder* b) {
    const sbj* groups = sbj_get(sbj_get(b->runtime, "groups"), "proxies");
    const sbj* group = b->ui->group ? sbj_get(groups, b->ui->group) : NULL;
    if (!sbj_is_array(sbj_get(group, "all"))) {
        g_clear_pointer(&b->ui->group, g_free);
        group = NULL;
    }
    if (b->online && !group) {
        sbj* items = section(b, "实时策略组");
        for (size_t i = 0; i < sbj_obj_len(groups); i++) {
            const char* tag = sbj_obj_key(groups, i);
            const sbj* option = sbj_obj_val(groups, i);
            if (!sbj_is_array(sbj_get(option, "all")))
                continue;
            sbj* item = choice(b, items, friendly(b, tag),
                               (sbl_choice){.op = GROUP, .x = tag}, true);
            sbj_set_str(item, "value", friendly(b, sbj_get_str(option, "now", "")));
        }
        if (!sbj_arr_len(items))
            add(items, "当前没有可切换的策略组");
        if (b->managed)
            return;
    }
    const sbj* members = group ? sbj_get(group, "all") : sbj_get(b->profile, "nodes");
    const char* active =
        group
            ? sbj_get_str(group, "now", "")
            : sbj_get_str(sbj_get(sbj_get(b->profile, "settings"), "selector_choices"),
                          SBL_DEFAULT, "");
    bool editable =
        group ? sbj_string_is(sbj_get(group, "type"), "Selector") : !b->managed;
    if (group) {
        sbj* back = sbj_get_or_object(b->doc, "back");
        sbj_set_str(back, "label", "返回");
        bind_choice(b, back, (sbl_choice){.op = PAGE, .number = PROXIES}, true);
        sbj_set_str(b->doc, "title", friendly(b, b->ui->group));
        sbj_set_str(b->doc, "screen", sbj_get_str(back, "id", ""));
        if (*active)
            command(b, sbj_get_or_array(b->doc, "actions"), "当前节点测速", SBL_DELAY,
                    active);
    } else
        sbj_set_str(b->doc, "title", b->managed ? "托管节点" : "默认节点");
    sbj_set_str(b->doc, "action", "选择");
    sbj_set_str(b->doc, "empty", "还没有节点，请添加订阅或同步配置");
    sbj_set_bool(b->doc, "searchable", true);
    for (size_t i = 0; i < sbj_arr_len(members); i++) {
        const sbj* member = sbj_arr_at(members, i);
        if (!group && sbj_string_is(sbj_get(member, "type"), "direct"))
            continue;
        const char* tag =
            group ? sbj_as_str(member, "") : sbj_get_str(member, "tag", "");
        const sbj* node = sbj_get(groups, tag);
        sbj* row = add(sbj_get(b->doc, "rows"), NULL);
        sbj_set_str(row, "name", friendly(b, tag));
        sbj_set_str(row, "group",
                    display(sbj_get_str(group ? node : member, "type", "代理")));
        bind_choice(b, row,
                    (sbl_choice){.action = SBL_SELECT_NODE,
                                 .x = group ? b->ui->group : SBL_DEFAULT,
                                 .y = tag},
                    editable);
        if (!strcmp(active, tag) ||
            (!group && !*active && editable && !sbj_get(b->doc, "selected")))
            sbj_set_str(b->doc, "selected", sbj_get_str(row, "id", ""));
        const sbj* history = sbj_get(node, "history");
        int64_t delay = sbj_get_int(b->ui->delays, tag, 0);
        if (!delay && sbj_arr_len(history))
            delay =
                sbj_get_int(sbj_arr_at(history, sbj_arr_len(history) - 1), "delay", 0);
        if (delay > 0)
            sbj_set_int(row, "latency", delay);
    }
}
static void subscriptions(builder* b) {
    sbj* actions = sbj_get_or_array(b->doc, "actions");
    sbj_set_bool(command(b, actions, "添加订阅", SBL_ADD_URL, NULL), "primary", true);
    command(b, actions, "粘贴导入", SBL_IMPORT, NULL);
    choice(b, actions, "文件导入", (sbl_choice){.op = FILE_PICKER}, true);
    const sbj* subs = sbj_get(b->profile, "subscriptions");
    if (!sbj_arr_len(subs))
        sbj_set_str(b->doc, "empty", "可导入订阅地址、代理链接或本地配置");
    else
        command(b, actions, "刷新全部", SBL_REFRESH, NULL);
    for (size_t i = 0; i < sbj_arr_len(subs); i++) {
        const sbj* sub = sbj_arr_at(subs, i);
        const char *id = sbj_get_str(sub, "id", ""),
                   *name = sbj_get_str(sub, "name", "");
        bool remote = sbj_get_bool(sub, "remote", false);
        sbj* items = section(b, display(name));
        sbj* entry = choice(b, items, remote ? "远程订阅" : "离线导入",
                            (sbl_choice){.op = DETAILS, .x = "subscriptions"}, true);
        sbj_set(entry, "value",
                sbj_str_take(sb_asprintf(
                    "%lld 个节点", (long long)sbj_get_int(sub, "node_count", 0))));
        if (*sbj_get_str(sub, "last_error", ""))
            sbj_set_str(entry, "detail", "刷新失败，查看导入报告");
        else if (sbj_get_int(sbj_get(sub, "report"), "skipped", 0))
            sbj_set_str(entry, "detail", "部分节点已跳过，查看导入报告");
        else
            sbj_set_str(entry, "detail", "查看更新时间、套餐和导入详情");
        const sbj* meta = sbj_get(sub, "metadata");
        if (sbj_get_bool(meta, "available", false)) {
            sbj_set(
                add(items, "已用流量"), "value",
                sbj_str_take(sb_asprintf(
                    "%.2f / %.2f GB", sbj_get_int(meta, "used_bytes", 0) / 1073741824.0,
                    sbj_get_int(meta, "total_bytes", 0) / 1073741824.0)));
            int64_t expiry =
                sbj_get_int(meta, "expires_at", sbj_get_int(meta, "expire", 0));
            GDateTime* date =
                expiry > 0 ? g_date_time_new_from_unix_local(expiry) : NULL;
            if (date) {
                char* value = g_date_time_format(date, "%Y-%m-%d");
                sbj_set_str(add(items, expiry < time(NULL) ? "已过期" : "有效期至"),
                            "value", value);
                g_free(value);
                g_date_time_unref(date);
            }
        }
        if (remote)
            command(b, items, "刷新", SBL_REFRESH, id);
        choice(b, items, "编辑",
               (sbl_choice){.action = SBL_EDIT_SUBSCRIPTION, .x = id, .y = name}, true);
        command(b, items, "删除", SBL_REMOVE_SUBSCRIPTION, id);
    }
}
static void routing(builder* b) {
    const char* keys[] = {"local_groups", "process_rules"};
    for (int k = 0; k < 2; k++) {
        const sbj* rules = sbj_get(sbj_get(b->profile, "settings"), keys[k]);
        sbj* items = section(b, k ? "应用与进程" : "域名分组");
        choice(b, items, k ? "添加进程规则" : "添加域名分组",
               (sbl_choice){.op = ADD_RULE, .number = k}, true);
        for (size_t i = 0; i < sbj_arr_len(rules); i++) {
            const sbj* rule = sbj_arr_at(rules, i);
            char* key = sbj_dump(rule, -1);
            sbj* entry =
                choice(b, items,
                       display(sbj_get_str(rule, "name", k ? "进程规则" : "域名分组")),
                       (sbl_choice){
                           .op = REMOVE_RULE, .x = keys[k], .y = key, .number = (int)i},
                       true);
            free(key);
            sbj_set_str(entry, "value", "移除");
            sbj_set_str(entry, "detail",
                        friendly(b, sbj_get_str(rule, "outbound", "")));
        }
    }
    choice(b, sbj_get_or_array(b->doc, "actions"), "查看完整规则",
           (sbl_choice){.op = DETAILS, .x = "routing"}, true);
}
static void settings(builder* b) {
    sbj* items = section(b, "连接配置");
    const sbj* all = sbj_get(b->state->view, "profiles");
    for (size_t i = 0; i < sbj_arr_len(all); i++) {
        const sbj* p = sbj_arr_at(all, i);
        const char* id = sbj_get_str(p, "id", "");
        bool active = !strcmp(id, b->ui->profile);
        sbj* item =
            choice(b, items, display(sbj_get_str(p, "name", "")),
                   (sbl_choice){.action = SBL_SELECT_PROFILE, .x = id}, !active);
        sbj_set_str(item, "value", active ? "当前" : "切换");
    }
    command(b, items, "新建", SBL_NEW_PROFILE, NULL);
    command(b, items, "重命名", SBL_RENAME_PROFILE, NULL);
    command(b, items, "删除当前配置", SBL_DELETE_PROFILE, NULL);
    items = section(b, "管理中心");
    choice(b, items, b->managed ? "重新绑定" : "加入管理中心",
           (sbl_choice){.action = SBL_ENROLL}, !b->online);
    if (b->managed) {
        sbj* sync = command(b, items, "同步配置", SBL_SYNC, NULL);
        if (sbj_get_bool(b->profile, "config_sync_pending", false))
            sbj_set_str(sync, "value", "有本地修改");
        command(b, items, "采用服务器配置", SBL_SYNC_USE_SERVER, NULL);
        command(b, items, "保留本机修改并同步", SBL_SYNC_KEEP_LOCAL, NULL);
        command(b, items, "脱离管理中心", SBL_DETACH, NULL);
    }
    items = section(b, "网络");
    bool proxy = sbj_get_bool(b->state->view, "system_proxy", false);
    sbj* item = choice(b, items, "GNOME 系统代理",
                       (sbl_choice){.action = SBL_PROXY_SETTING, .number = !proxy},
                       sbj_get_bool(b->state->view, "system_proxy_available", false));
    sbj_set_bool(item, "checked", proxy);
    sbj_set_str(item, "detail", "断开连接时恢复原来的设置");
    items = section(b, "自动刷新订阅");
    const int minutes[] = {0, 60, 360, 1440};
    const char* labels[] = {"关闭", "每小时", "每 6 小时", "每天"};
    for (size_t i = 0; i < G_N_ELEMENTS(minutes); i++) {
        bool selected = minutes[i] == sbj_get_int(b->profile, "refresh_minutes", 360);
        sbj* row =
            choice(b, items, labels[i],
                   (sbl_choice){.action = SBL_REFRESH_INTERVAL, .number = minutes[i]},
                   !selected);
        if (selected)
            sbj_set_str(row, "value", "当前");
    }
    items = section(b, "sb-easy " SBL_VERSION);
    choice(b, items, "打开系统软件管理器", (sbl_choice){.op = SOFTWARE}, true);
    choice(b, items, "存储位置与更新说明", (sbl_choice){.op = DETAILS, .x = "settings"},
           true);
}
static void traffic(builder* b) {
    stats(b);
    const sbj* connections = sbj_get(sbj_get(b->runtime, "telemetry"), "connections");
    choice(b, sbj_get_or_array(b->doc, "actions"), "查看目标与完整链路",
           (sbl_choice){.op = DETAILS, .x = "diagnostics"}, true);
    sbj_set_str(b->doc, "empty", b->online ? "暂无活动连接" : "连接后显示实时流量");
    for (size_t i = 0; i < sbj_arr_len(connections); i++) {
        const sbj* entry = sbj_arr_at(connections, i);
        sbj* row = add(sbj_get(b->doc, "rows"), NULL);
        sbj_set(row, "id", sbj_str_take(sb_asprintf("connection-%zu", i)));
        sbj_set_bool(row, "disabled", true);
        sbj_set_str(row, "name",
                    friendly(b, sbj_as_str(sbj_arr_at(sbj_get(entry, "chains"), 0),
                                           "活动连接")));
        sbj_set(row, "detail",
                sbj_str_take(sb_asprintf("上传 %.1f KB · 下载 %.1f KB",
                                         sbj_get_int(entry, "upload", 0) / 1024.0,
                                         sbj_get_int(entry, "download", 0) / 1024.0)));
    }
}
char* sbl_document(sbl_workspace* ui, const sbl_presentation* state) {
    const char* id = sbj_get_str(state->view, "selected_id", "");
    if (g_strcmp0(ui->profile, id)) {
        sbl_workspace_free(ui);
        ui->profile = g_strdup(id);
    }
    if (ui->choices)
        g_hash_table_remove_all(ui->choices);
    else
        ui->choices =
            g_hash_table_new_full(g_str_hash, g_str_equal, g_free, destroy_choice);
    const sbj* p = sbl_profile(state->view, id);
    const sbj* runtime = sbj_get(state->view, "runtime");
    sbj* doc = sbj_object();
    builder b = {ui,
                 state,
                 p,
                 runtime,
                 sbj_string_is(sbj_get(p, "mode"), "managed"),
                 sbj_get_bool(runtime, "running", false),
                 doc};
    const char* ids[] = {"home",    "proxies", "subscriptions", "routing",
                         "traffic", "tools",   "settings"};
    const char* labels[] = {"总览", "代理", "订阅", "路由", "流量", "诊断", "设置"};
    sbj_set_str(doc, "mode", "workspace");
    sbj_set_str(doc, "locale", "zh");
    sbj_set_str(doc, "screen", ids[ui->page]);
    sbj_set_str(doc, "title", labels[ui->page]);
    sbj_set(doc, "rows", sbj_array());
    if (!sbj_get_bool(state->view, "opened", false)) {
        sbj_set_str(doc, "title", "等待解锁钥匙串");
        sbj_set_str(doc, "empty", "请先解锁系统钥匙串，再重试。");
    } else {
        const char* name = display(sbj_get_str(p, "name", ""));
        const char* mode = b.managed ? "托管连接" : "独立连接";
        if (strcmp(name, mode))
            sbj_set(doc, "subtitle", sbj_str_take(sb_asprintf("%s · %s", name, mode)));
        else
            sbj_set_str(doc, "subtitle", mode);
        for (size_t i = 0; i < G_N_ELEMENTS(ids); i++) {
            sbj* tab = choice(&b, sbj_get_or_array(doc, "tabs"), labels[i],
                              (sbl_choice){.op = PAGE, .number = (int)i}, true);
            if (ui->page == i)
                sbj_set_str(doc, "active", sbj_get_str(tab, "id", ""));
        }
        switch (ui->page) {
        case HOME:
            home(&b);
            break;
        case PROXIES:
            proxies(&b);
            break;
        case SUBSCRIPTIONS:
            subscriptions(&b);
            break;
        case ROUTING:
            routing(&b);
            break;
        case SETTINGS:
            settings(&b);
            break;
        case TRAFFIC:
            traffic(&b);
            break;
        case TOOLS: {
            sbj* items = section(&b, "路由测试");
            sbj* test = choice(&b, items, "测试网址", (sbl_choice){.action = SBL_PROBE},
                               b.online);
            sbj_set_str(test, "detail",
                        ui->probe  ? ui->probe
                        : b.online ? "通过当前核心发起 HTTP 请求"
                                   : "请先连接");
            choice(&b, items, "查看匹配规则和连接记录",
                   (sbl_choice){.op = DETAILS, .x = "diagnostics"}, true);
            break;
        }
        }
    }
    char* text = sbj_dump(doc, -1);
    sbj_free(doc);
    return text;
}
