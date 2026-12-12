#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "axon.h"

typedef struct {
    atomic_int count;
} log_ctx_t;

typedef struct {
    axon_client_t *client;
    atomic_int event_count;
    atomic_int reentrant_ok;
    atomic_int saw_im_queued;
} event_cb_ctx_t;

static void on_log(uint8_t level, const char *target, const char *message, void *user_data) {
    (void)level;
    (void)target;
    (void)message;
    if (user_data != NULL) {
        log_ctx_t *ctx = (log_ctx_t *)user_data;
        atomic_fetch_add(&ctx->count, 1);
    }
}

static void on_event(const axon_event_t *ev, void *user_data) {
    if (ev == NULL || user_data == NULL) {
        return;
    }
    event_cb_ctx_t *ctx = (event_cb_ctx_t *)user_data;
    atomic_fetch_add(&ctx->event_count, 1);
    if (ev->event_type == AXON_EVENT_IM_DELIVERY_QUEUED) {
        atomic_store(&ctx->saw_im_queued, 1);
    }
    if (ctx->client != NULL) {
        char *status = NULL;
        axon_error_t err = {0, NULL};
        if (axon_client_get_status_json(ctx->client, &status, &err) == AXON_OK && status != NULL) {
            atomic_store(&ctx->reentrant_ok, 1);
            axon_string_free(status);
        }
        axon_error_free(&err);
    }
}

static int extract_json_string(const char *json, const char *key, char *out, size_t out_cap) {
    char pattern[128];
    int n = snprintf(pattern, sizeof(pattern), "\"%s\":\"", key);
    if (n <= 0 || (size_t)n >= sizeof(pattern)) {
        return 0;
    }
    const char *pos = strstr(json, pattern);
    if (pos == NULL) {
        return 0;
    }
    pos += (size_t)n;
    size_t i = 0;
    while (*pos != '\0' && *pos != '"') {
        if (*pos == '\\' && *(pos + 1) != '\0') {
            pos++;
        }
        if (i + 1 >= out_cap) {
            return 0;
        }
        out[i++] = *pos++;
    }
    if (*pos != '"') {
        return 0;
    }
    out[i] = '\0';
    return 1;
}

static int check_negative_safety(void) {
    axon_error_t err = {0, NULL};
    axon_client_t *client = NULL;

    if (axon_abi_version() != AXON_ABI_VERSION) {
        fprintf(stderr, "unexpected ABI version: %u\n", axon_abi_version());
        return 1;
    }
    const char *ver = axon_version_string();
    if (ver == NULL || ver[0] == '\0') {
        fprintf(stderr, "empty version string\n");
        return 1;
    }

    if (axon_client_create(NULL, &client, &err) != AXON_ERR_NULL_POINTER) {
        fprintf(stderr, "expected AXON_ERR_NULL_POINTER for NULL cfg\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    if (axon_client_create(NULL, NULL, &err) != AXON_ERR_NULL_POINTER) {
        fprintf(stderr, "expected AXON_ERR_NULL_POINTER for NULL out_client\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    axon_client_config_t bad_ver;
    memset(&bad_ver, 0, sizeof(bad_ver));
    bad_ver.abi_version = 9999u;
    bad_ver.struct_size = (uint32_t)sizeof(axon_client_config_t);
    if (axon_client_create(&bad_ver, &client, &err) != AXON_ERR_ABI_MISMATCH) {
        fprintf(stderr, "expected AXON_ERR_ABI_MISMATCH for wrong abi_version\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    axon_client_config_t bad_size;
    memset(&bad_size, 0, sizeof(bad_size));
    bad_size.abi_version = AXON_ABI_VERSION;
    bad_size.struct_size = 4u;
    if (axon_client_create(&bad_size, &client, &err) != AXON_ERR_ABI_MISMATCH) {
        fprintf(stderr, "expected AXON_ERR_ABI_MISMATCH for wrong struct_size\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    axon_client_config_t bad_json;
    memset(&bad_json, 0, sizeof(bad_json));
    bad_json.abi_version = AXON_ABI_VERSION;
    bad_json.struct_size = (uint32_t)sizeof(axon_client_config_t);
    bad_json.config_json = "{not-valid-json";
    if (axon_client_create(&bad_json, &client, &err) != AXON_ERR_INVALID_ARG) {
        fprintf(stderr, "expected AXON_ERR_INVALID_ARG for broken JSON\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    const char invalid_utf8[3] = {(char)0xff, (char)0xfe, '\0'};
    char *tmp_out = NULL;
    if (axon_compute_safety_code(invalid_utf8, invalid_utf8, &tmp_out, &err) != AXON_ERR_INVALID_ARG) {
        fprintf(stderr, "expected AXON_ERR_INVALID_ARG for invalid UTF-8\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    if (axon_client_start(NULL, &err) != AXON_ERR_NULL_POINTER) {
        fprintf(stderr, "expected AXON_ERR_NULL_POINTER for start(NULL)\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    if (axon_term_write(NULL, NULL, NULL, 0, &err) != AXON_ERR_NULL_POINTER) {
        fprintf(stderr, "expected AXON_ERR_NULL_POINTER for term_write(NULL)\n");
        axon_error_free(&err);
        return 1;
    }
    axon_error_free(&err);

    axon_client_destroy(NULL);
    axon_string_free(NULL);
    axon_error_free(NULL);
    axon_event_free(NULL);
    axon_bytes_t empty_bytes = {NULL, 0};
    axon_bytes_free(empty_bytes);

    return 0;
}

static int check_local_identity_helpers(void) {
    axon_error_t err = {0, NULL};
    char *user_json = NULL;
    char *device_json = NULL;
    char *contact_json = NULL;
    char *safety_code = NULL;
    char secret_hex[128];
    char pub_hex[128];

    if (axon_identity_generate_user(&user_json, &err) != AXON_OK || user_json == NULL) {
        fprintf(stderr, "axon_identity_generate_user failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        return 1;
    }
    if (!extract_json_string(user_json, "user_secret_hex", secret_hex, sizeof(secret_hex)) ||
        !extract_json_string(user_json, "user_pub_hex", pub_hex, sizeof(pub_hex))) {
        fprintf(stderr, "failed to parse generated user JSON\n");
        axon_string_free(user_json);
        return 1;
    }

    if (axon_identity_provision_device(secret_hex, 1, 86400, 1, &device_json, &err) != AXON_OK ||
        device_json == NULL) {
        fprintf(stderr, "axon_identity_provision_device failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_string_free(user_json);
        return 1;
    }

    if (axon_identity_export_contact_card(device_json, "C-Smoke", &contact_json, &err) != AXON_OK ||
        contact_json == NULL) {
        fprintf(stderr, "axon_identity_export_contact_card failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_string_free(device_json);
        axon_string_free(user_json);
        return 1;
    }

    if (axon_compute_safety_code(pub_hex, pub_hex, &safety_code, &err) != AXON_OK ||
        safety_code == NULL || strlen(safety_code) == 0) {
        fprintf(stderr, "axon_compute_safety_code failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_string_free(contact_json);
        axon_string_free(device_json);
        axon_string_free(user_json);
        return 1;
    }

    axon_string_free(safety_code);
    axon_string_free(contact_json);
    axon_string_free(device_json);
    axon_string_free(user_json);
    return 0;
}

static int run_live_e2e(const char *relay_addr, const char *spki_pin, const char *relay_pub) {
    const char *invite = getenv("AXON_TEST_INVITE");
    const char *server_name = getenv("AXON_TEST_SERVER_NAME");
    const char *user_secret = getenv("AXON_TEST_USER_SECRET_HEX");
    const char *host_device_id = getenv("AXON_TEST_HOST_DEVICE_ID");
    const char *peer_contact_json = getenv("AXON_TEST_PEER_CONTACT_JSON");
    const char *peer_user_id = getenv("AXON_TEST_PEER_USER_ID");
    const char *agent_id = getenv("AXON_TEST_AGENT_ID");
    const char *data_dir = getenv("AXON_TEST_DATA_DIR");
    if (server_name == NULL || server_name[0] == '\0') {
        server_name = "localhost";
    }

    axon_error_t err = {0, NULL};
    char *generated_user = NULL;
    char *device_json = NULL;
    char secret_buf[128];

    if (user_secret != NULL && user_secret[0] != '\0') {
        snprintf(secret_buf, sizeof(secret_buf), "%s", user_secret);
    } else {
        if (axon_identity_generate_user(&generated_user, &err) != AXON_OK) {
            fprintf(stderr, "generate_user failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            return 1;
        }
        if (!extract_json_string(generated_user, "user_secret_hex", secret_buf, sizeof(secret_buf))) {
            axon_string_free(generated_user);
            return 1;
        }
    }

    if (axon_identity_provision_device(secret_buf, 1, 86400, 99, &device_json, &err) != AXON_OK) {
        fprintf(stderr, "provision_device failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_string_free(generated_user);
        return 1;
    }
    axon_string_free(generated_user);

    size_t cfg_cap = strlen(device_json) + 2048;
    char *cfg_json = (char *)malloc(cfg_cap);
    if (cfg_json == NULL) {
        axon_string_free(device_json);
        return 1;
    }

    if (invite != NULL && invite[0] != '\0') {
        snprintf(
            cfg_json,
            cfg_cap,
            "{\"identity_json\":%s,\"relay_addr\":\"%s\",\"server_name\":\"%s\","
            "\"spki_pins\":[\"%s\"],\"relay_pubkey_hex\":\"%s\",\"invite_code\":\"%s\","
            "\"enable_lan\":false,\"enable_mdns\":false,\"relay_only\":true}",
            device_json,
            relay_addr,
            server_name,
            spki_pin,
            relay_pub,
            invite
        );
    } else {
        snprintf(
            cfg_json,
            cfg_cap,
            "{\"identity_json\":%s,\"relay_addr\":\"%s\",\"server_name\":\"%s\","
            "\"spki_pins\":[\"%s\"],\"relay_pubkey_hex\":\"%s\","
            "\"enable_lan\":false,\"enable_mdns\":false,\"relay_only\":true}",
            device_json,
            relay_addr,
            server_name,
            spki_pin,
            relay_pub
        );
    }
    axon_string_free(device_json);

    axon_client_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.abi_version = AXON_ABI_VERSION;
    cfg.struct_size = (uint32_t)sizeof(axon_client_config_t);
    cfg.data_dir = data_dir;
    cfg.config_json = cfg_json;

    axon_client_t *client = NULL;
    axon_status_t st = axon_client_create(&cfg, &client, &err);
    free(cfg_json);
    if (st != AXON_OK || client == NULL) {
        fprintf(stderr, "axon_client_create failed (%d): %s\n", st, err.message ? err.message : "");
        axon_error_free(&err);
        return 1;
    }

    if (axon_client_wait_connected(client, 100, &err) != AXON_ERR_INVALID_STATE) {
        fprintf(stderr, "expected AXON_ERR_INVALID_STATE before start\n");
        axon_error_free(&err);
        axon_client_destroy(client);
        return 1;
    }
    axon_error_free(&err);

    if (axon_client_start(client, &err) != AXON_OK) {
        fprintf(stderr, "axon_client_start failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_client_destroy(client);
        return 1;
    }

    if (axon_client_wait_connected(client, 8000, &err) != AXON_OK) {
        fprintf(stderr, "axon_client_wait_connected failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_client_destroy(client);
        return 1;
    }

    int saw_connected = 0;
    for (int i = 0; i < 20 && !saw_connected; i++) {
        axon_event_t ev = {0, {NULL, 0}};
        st = axon_client_poll_event(client, 200, &ev, &err);
        if (st != AXON_OK) {
            fprintf(stderr, "axon_client_poll_event failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
        if (ev.event_type == AXON_EVENT_RELAY_CONNECTED) {
            saw_connected = 1;
        }
        axon_event_free(&ev);
    }
    if (!saw_connected) {
        fprintf(stderr, "did not receive AXON_EVENT_RELAY_CONNECTED via poll\n");
        axon_client_destroy(client);
        return 1;
    }

    char *status_json = NULL;
    if (axon_client_get_status_json(client, &status_json, &err) != AXON_OK || status_json == NULL) {
        fprintf(stderr, "axon_client_get_status_json failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_client_destroy(client);
        return 1;
    }
    if (strstr(status_json, "\"relay_connected\":true") == NULL) {
        fprintf(stderr, "unexpected status json: %s\n", status_json);
        axon_string_free(status_json);
        axon_client_destroy(client);
        return 1;
    }
    axon_string_free(status_json);

    if (peer_contact_json != NULL && peer_contact_json[0] != '\0' &&
        peer_user_id != NULL && peer_user_id[0] != '\0') {
        char *safety_code = NULL;
        if (axon_im_add_contact_json(client, peer_contact_json, &safety_code, &err) != AXON_OK) {
            fprintf(stderr, "axon_im_add_contact_json failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
        axon_string_free(safety_code);

        if (axon_im_verify_friend(client, peer_user_id, &err) != AXON_OK) {
            fprintf(stderr, "axon_im_verify_friend failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }

        event_cb_ctx_t cb_ctx;
        cb_ctx.client = client;
        atomic_init(&cb_ctx.event_count, 0);
        atomic_init(&cb_ctx.reentrant_ok, 0);
        atomic_init(&cb_ctx.saw_im_queued, 0);

        if (axon_client_set_event_callback(client, on_event, &cb_ctx, &err) != AXON_OK) {
            fprintf(stderr, "axon_client_set_event_callback failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }

        axon_event_t blocked_ev = {0, {NULL, 0}};
        if (axon_client_poll_event(client, 10, &blocked_ev, &err) != AXON_ERR_INVALID_STATE) {
            fprintf(stderr, "expected AXON_ERR_INVALID_STATE when polling with active callback\n");
            axon_error_free(&err);
            axon_event_free(&blocked_ev);
            axon_client_destroy(client);
            return 1;
        }
        axon_error_free(&err);
        axon_event_free(&blocked_ev);

        char *msg_id = NULL;
        if (axon_im_send_text(client, peer_user_id, "hello-from-c-sdk", &msg_id, &err) != AXON_OK) {
            fprintf(stderr, "axon_im_send_text failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
        axon_string_free(msg_id);

        for (int i = 0; i < 100 && !atomic_load(&cb_ctx.saw_im_queued); i++) {
            axon_event_t unused = {0, {NULL, 0}};
            (void)unused;
            uint32_t pulled = 0;
            axon_client_drain_mailbox(client, 50, &pulled, &err);
            axon_error_free(&err);
        }

        if (!atomic_load(&cb_ctx.saw_im_queued) || !atomic_load(&cb_ctx.reentrant_ok)) {
            fprintf(stderr, "event callback did not fire or reentrant call failed\n");
            axon_client_destroy(client);
            return 1;
        }

        if (axon_client_set_event_callback(client, NULL, NULL, &err) != AXON_OK) {
            fprintf(stderr, "failed to clear event callback: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
    }

    if (host_device_id != NULL && host_device_id[0] != '\0') {
        char *sess_json = NULL;
        if (axon_term_create(
                client,
                host_device_id,
                "{\"name\":\"c-sdk-term\",\"cols\":100,\"rows\":30,\"attach_mode\":1}",
                &sess_json,
                &err
            ) != AXON_OK || sess_json == NULL) {
            fprintf(stderr, "axon_term_create failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }

        char session_id[128];
        if (!extract_json_string(sess_json, "session_id", session_id, sizeof(session_id))) {
            fprintf(stderr, "failed to extract session_id from %s\n", sess_json);
            axon_string_free(sess_json);
            axon_client_destroy(client);
            return 1;
        }
        axon_string_free(sess_json);

        const char *cmd = "echo C_SDK_TERM_ROUNDTRIP_OK\n";
        if (axon_term_write(client, session_id, (const uint8_t *)cmd, strlen(cmd), &err) != AXON_OK) {
            fprintf(stderr, "axon_term_write failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }

        int saw_term_ok = 0;
        for (int i = 0; i < 60 && !saw_term_ok; i++) {
            axon_event_t ev = {0, {NULL, 0}};
            if (axon_client_poll_event(client, 150, &ev, &err) != AXON_OK) {
                fprintf(stderr, "poll term output failed: %s\n", err.message ? err.message : "");
                axon_error_free(&err);
                axon_client_destroy(client);
                return 1;
            }
            if (ev.event_type == AXON_EVENT_TERM_OUTPUT && ev.payload.ptr != NULL && ev.payload.len > 0) {
                char *buf = (char *)malloc(ev.payload.len + 1);
                if (buf != NULL) {
                    memcpy(buf, ev.payload.ptr, ev.payload.len);
                    buf[ev.payload.len] = '\0';
                    if (strstr(buf, "C_SDK_TERM_ROUNDTRIP_OK") != NULL) {
                        saw_term_ok = 1;
                    }
                    free(buf);
                }
            }
            axon_event_free(&ev);
        }
        if (!saw_term_ok) {
            fprintf(stderr, "did not observe terminal output C_SDK_TERM_ROUNDTRIP_OK\n");
            axon_client_destroy(client);
            return 1;
        }

        if (axon_term_change_mode(client, session_id, 0, &err) != AXON_OK) {
            fprintf(stderr, "axon_term_change_mode(ReadOnly) failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }

        const char *blocked = "echo SHOULD_BE_BLOCKED\n";
        if (axon_term_write(client, session_id, (const uint8_t *)blocked, strlen(blocked), &err) !=
            AXON_ERR_PERMISSION_DENIED) {
            fprintf(stderr, "expected AXON_ERR_PERMISSION_DENIED in ReadOnly mode\n");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
        axon_error_free(&err);

        if (axon_term_detach(client, session_id, &err) != AXON_OK) {
            fprintf(stderr, "axon_term_detach failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }

        if (axon_term_close(client, host_device_id, session_id, &err) != AXON_OK) {
            fprintf(stderr, "axon_term_close failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
    }

    if (host_device_id != NULL && host_device_id[0] != '\0' &&
        agent_id != NULL && agent_id[0] != '\0') {
        char *agents_json = NULL;
        if (axon_agent_list_json(client, host_device_id, &agents_json, &err) != AXON_OK ||
            agents_json == NULL) {
            fprintf(stderr, "axon_agent_list_json failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
        axon_string_free(agents_json);

        char task_req[512];
        snprintf(
            task_req,
            sizeof(task_req),
            "{\"agent_id\":\"%s\",\"prompt\":\"need-approval c-sdk check\"}",
            agent_id
        );
        char *task_resp = NULL;
        if (axon_agent_submit_task(client, host_device_id, task_req, &task_resp, &err) != AXON_OK ||
            task_resp == NULL) {
            fprintf(stderr, "axon_agent_submit_task failed: %s\n", err.message ? err.message : "");
            axon_error_free(&err);
            axon_client_destroy(client);
            return 1;
        }
        char task_id[128];
        if (!extract_json_string(task_resp, "task_id", task_id, sizeof(task_id))) {
            fprintf(stderr, "failed to extract task_id from %s\n", task_resp);
            axon_string_free(task_resp);
            axon_client_destroy(client);
            return 1;
        }
        axon_string_free(task_resp);

        int replied_prompt = 0;
        int task_completed = 0;
        for (int i = 0; i < 80 && !task_completed; i++) {
            axon_event_t ev = {0, {NULL, 0}};
            if (axon_client_poll_event(client, 150, &ev, &err) != AXON_OK) {
                fprintf(stderr, "poll agent event failed: %s\n", err.message ? err.message : "");
                axon_error_free(&err);
                axon_client_destroy(client);
                return 1;
            }
            if (ev.payload.ptr != NULL && ev.payload.len > 0) {
                char *buf = (char *)malloc(ev.payload.len + 1);
                if (buf != NULL) {
                    memcpy(buf, ev.payload.ptr, ev.payload.len);
                    buf[ev.payload.len] = '\0';
                    if (ev.event_type == AXON_EVENT_AGENT_PROMPT_ASK && !replied_prompt) {
                        char ask_id[128];
                        char option_id[128];
                        if (extract_json_string(buf, "ask_id", ask_id, sizeof(ask_id)) &&
                            extract_json_string(buf, "option_id", option_id, sizeof(option_id))) {
                            char reply_json[512];
                            snprintf(
                                reply_json,
                                sizeof(reply_json),
                                "{\"task_id\":\"%s\",\"selected_option_id\":\"%s\"}",
                                task_id,
                                option_id
                            );
                            if (axon_agent_reply_prompt(
                                    client,
                                    host_device_id,
                                    ask_id,
                                    reply_json,
                                    &err
                                ) != AXON_OK) {
                                fprintf(
                                    stderr,
                                    "axon_agent_reply_prompt failed: %s\n",
                                    err.message ? err.message : ""
                                );
                                axon_error_free(&err);
                                free(buf);
                                axon_event_free(&ev);
                                axon_client_destroy(client);
                                return 1;
                            }
                            replied_prompt = 1;
                        }
                    } else if (ev.event_type == AXON_EVENT_AGENT_STREAM &&
                               strstr(buf, "\"kind\":5") != NULL) {
                        task_completed = 1;
                    }
                    free(buf);
                }
            }
            axon_event_free(&ev);
        }

        if (!replied_prompt || !task_completed) {
            fprintf(
                stderr,
                "agent workflow incomplete: replied_prompt=%d task_completed=%d\n",
                replied_prompt,
                task_completed
            );
            axon_client_destroy(client);
            return 1;
        }
    }

    if (axon_client_stop(client, &err) != AXON_OK) {
        fprintf(stderr, "axon_client_stop failed: %s\n", err.message ? err.message : "");
        axon_error_free(&err);
        axon_client_destroy(client);
        return 1;
    }

    axon_client_destroy(client);
    return 0;
}

int main(void) {
    log_ctx_t log_ctx;
    atomic_init(&log_ctx.count, 0);

    if (axon_set_log_callback(on_log, &log_ctx) != AXON_OK) {
        fprintf(stderr, "axon_set_log_callback failed\n");
        return 1;
    }

    if (check_negative_safety() != 0) {
        axon_set_log_callback(NULL, NULL);
        return 1;
    }

    if (check_local_identity_helpers() != 0) {
        axon_set_log_callback(NULL, NULL);
        return 1;
    }

    const char *relay_addr = getenv("AXON_TEST_RELAY_ADDR");
    const char *spki_pin = getenv("AXON_TEST_SPKI_PIN");
    const char *relay_pub = getenv("AXON_TEST_RELAY_PUBKEY");

    int rc = 0;
    if (relay_addr != NULL && relay_addr[0] != '\0' &&
        spki_pin != NULL && spki_pin[0] != '\0' &&
        relay_pub != NULL && relay_pub[0] != '\0') {
        rc = run_live_e2e(relay_addr, spki_pin, relay_pub);
        if (rc == 0 && atomic_load(&log_ctx.count) == 0) {
            fprintf(stderr, "expected host log callback to receive SDK log events\n");
            rc = 1;
        }
    }

    axon_set_log_callback(NULL, NULL);
    if (rc == 0) {
        printf("c_smoke OK (abi=%u, version=%s, logs=%d)\n",
               axon_abi_version(),
               axon_version_string(),
               atomic_load(&log_ctx.count));
    }
    return rc;
}
