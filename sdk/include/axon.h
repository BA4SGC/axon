#ifndef AXON_SDK_H
#define AXON_SDK_H



#include <stddef.h>
#include <stdint.h>

#define AXON_ABI_VERSION 1

#define AXON_LOG_ERROR 1

#define AXON_LOG_WARN 2

#define AXON_LOG_INFO 3

#define AXON_LOG_DEBUG 4

#define AXON_EVENT_NONE 0

#define AXON_EVENT_RELAY_CONNECTED 1

#define AXON_EVENT_RELAY_DISCONNECTED 2

#define AXON_EVENT_PEER_AUTHENTICATED 3

#define AXON_EVENT_DEVICE_REVOKED 4

#define AXON_EVENT_MAILBOX_PENDING 5

#define AXON_EVENT_PATH_SWITCHED 6

#define AXON_EVENT_LAN_PEER_DISCOVERED 7

#define AXON_EVENT_LAN_AUTH_REJECTED 8

#define AXON_EVENT_IM_MESSAGE 100

#define AXON_EVENT_IM_RECEIPT 101

#define AXON_EVENT_IM_FRIEND_REQUEST 102

#define AXON_EVENT_IM_FRIEND_ACCEPTED 103

#define AXON_EVENT_IM_FRIEND_KEY_ALERT 104

#define AXON_EVENT_IM_GROUP_UPDATED 105

#define AXON_EVENT_IM_DELIVERY_QUEUED 106

#define AXON_EVENT_TERM_OUTPUT 200

#define AXON_EVENT_TERM_MODE_CHANGED 201

#define AXON_EVENT_TERM_HOST_ERROR 202

#define AXON_EVENT_AGENT_STREAM 300

#define AXON_EVENT_AGENT_PROMPT_ASK 301

#define AXON_EVENT_AGENT_PROMPT_CLOSED 302

typedef struct axon_client_t axon_client_t;

typedef struct {
  uint8_t *ptr;
  size_t len;
} axon_bytes_t;

typedef int32_t axon_status_t;

typedef struct {
  axon_status_t code;
  char *message;
} axon_error_t;

typedef struct {
  uint32_t event_type;
  axon_bytes_t payload;
} axon_event_t;

typedef void (*axon_log_cb_t)(uint8_t level,
                              const char *target,
                              const char *message,
                              void *user_data);

typedef struct {
  uint32_t abi_version;
  uint32_t struct_size;
  const char *data_dir;
  const char *config_json;
} axon_client_config_t;

typedef void (*axon_event_cb_t)(const axon_event_t *ev, void *user_data);

#define AXON_OK 0

#define AXON_ERR_INVALID_ARG 1

#define AXON_ERR_NULL_POINTER 2

#define AXON_ERR_ABI_MISMATCH 3

#define AXON_ERR_INVALID_STATE 4

#define AXON_ERR_NOT_CONNECTED 10

#define AXON_ERR_AUTH_FAILED 11

#define AXON_ERR_PERMISSION_DENIED 12

#define AXON_ERR_QUOTA_EXCEEDED 13

#define AXON_ERR_TIMEOUT 14

#define AXON_ERR_NOT_FOUND 15

#define AXON_ERR_PROTOCOL 20

#define AXON_ERR_CRYPTO 21

#define AXON_ERR_STORAGE 22

#define AXON_ERR_INTERNAL_PANIC 99

#ifdef __cplusplus
extern "C" {
#endif

uint32_t axon_abi_version(void);

const char *axon_version_string(void);

void axon_bytes_free(axon_bytes_t buf);

void axon_string_free(char *str_ptr);

void axon_error_free(axon_error_t *err);

void axon_event_free(axon_event_t *ev);

axon_status_t axon_set_log_callback(axon_log_cb_t cb, void *user_data);

axon_status_t axon_identity_generate_user(char **out_user_json, axon_error_t *out_err);

axon_status_t axon_identity_provision_device(const char *user_secret_hex,
                                             uint8_t role,
                                             uint64_t valid_secs,
                                             uint64_t cert_seq,
                                             char **out_device_json,
                                             axon_error_t *out_err);

axon_status_t axon_identity_export_contact_card(const char *device_json,
                                                const char *display_name,
                                                char **out_contact_json,
                                                axon_error_t *out_err);

axon_status_t axon_compute_safety_code(const char *local_user_pub_hex,
                                       const char *peer_user_pub_hex,
                                       char **out_safety_code,
                                       axon_error_t *out_err);

axon_status_t axon_client_create(const axon_client_config_t *cfg,
                                 axon_client_t **out_client,
                                 axon_error_t *out_err);

axon_status_t axon_client_start(axon_client_t *client, axon_error_t *out_err);

axon_status_t axon_client_stop(axon_client_t *client, axon_error_t *out_err);

void axon_client_destroy(axon_client_t *client);

axon_status_t axon_client_wait_connected(axon_client_t *client,
                                         uint32_t timeout_ms,
                                         axon_error_t *out_err);

axon_status_t axon_client_get_status_json(axon_client_t *client,
                                          char **out_json,
                                          axon_error_t *out_err);

axon_status_t axon_client_set_relay_only(axon_client_t *client,
                                         uint8_t relay_only,
                                         axon_error_t *out_err);

axon_status_t axon_client_add_static_lan_peer(axon_client_t *client,
                                              const char *device_id,
                                              const char *socket_addr,
                                              axon_error_t *out_err);

axon_status_t axon_client_drain_mailbox(axon_client_t *client,
                                        uint32_t timeout_ms,
                                        uint32_t *out_pulled_count,
                                        axon_error_t *out_err);

axon_status_t axon_client_notify_network_changed(axon_client_t *client, axon_error_t *out_err);

axon_status_t axon_client_set_heartbeat_interval(axon_client_t *client,
                                                 uint32_t interval_secs,
                                                 axon_error_t *out_err);

axon_status_t axon_client_poll_event(axon_client_t *client,
                                     uint32_t timeout_ms,
                                     axon_event_t *out_event,
                                     axon_error_t *out_err);

axon_status_t axon_client_set_event_callback(axon_client_t *client,
                                             axon_event_cb_t cb,
                                             void *user_data,
                                             axon_error_t *out_err);

axon_status_t axon_im_add_contact_json(axon_client_t *client,
                                       const char *contact_card_json,
                                       char **out_safety_code,
                                       axon_error_t *out_err);

axon_status_t axon_im_verify_friend(axon_client_t *client,
                                    const char *friend_user_id,
                                    axon_error_t *out_err);

axon_status_t axon_im_send_text(axon_client_t *client,
                                const char *target_id,
                                const char *utf8_text,
                                char **out_msg_id,
                                axon_error_t *out_err);

axon_status_t axon_im_create_group(axon_client_t *client,
                                   const char *group_name,
                                   const char *member_user_ids_json,
                                   char **out_group_id,
                                   axon_error_t *out_err);

axon_status_t axon_im_send_group_text(axon_client_t *client,
                                      const char *group_id,
                                      const char *utf8_text,
                                      char **out_msg_id,
                                      axon_error_t *out_err);

axon_status_t axon_im_list_friends_json(axon_client_t *client,
                                        char **out_json,
                                        axon_error_t *out_err);

axon_status_t axon_im_list_messages_json(axon_client_t *client,
                                         const char *conversation_id,
                                         uint32_t limit,
                                         char **out_json,
                                         axon_error_t *out_err);

axon_status_t axon_term_list_json(axon_client_t *client,
                                  const char *host_device_id,
                                  char **out_json,
                                  axon_error_t *out_err);

axon_status_t axon_term_create(axon_client_t *client,
                               const char *host_device_id,
                               const char *create_req_json,
                               char **out_session_json,
                               axon_error_t *out_err);

axon_status_t axon_term_attach(axon_client_t *client,
                               const char *host_device_id,
                               const char *session_id,
                               uint8_t mode,
                               axon_error_t *out_err);

axon_status_t axon_term_write(axon_client_t *client,
                              const char *session_id,
                              const uint8_t *data,
                              size_t len,
                              axon_error_t *out_err);

axon_status_t axon_term_resize(axon_client_t *client,
                               const char *session_id,
                               uint16_t cols,
                               uint16_t rows,
                               axon_error_t *out_err);

axon_status_t axon_term_change_mode(axon_client_t *client,
                                    const char *session_id,
                                    uint8_t action,
                                    axon_error_t *out_err);

axon_status_t axon_term_detach(axon_client_t *client,
                               const char *session_id,
                               axon_error_t *out_err);

axon_status_t axon_term_close(axon_client_t *client,
                              const char *host_device_id,
                              const char *session_id,
                              axon_error_t *out_err);

axon_status_t axon_agent_list_json(axon_client_t *client,
                                   const char *host_device_id,
                                   char **out_json,
                                   axon_error_t *out_err);

axon_status_t axon_agent_submit_task(axon_client_t *client,
                                     const char *host_device_id,
                                     const char *task_req_json,
                                     char **out_task_json,
                                     axon_error_t *out_err);

axon_status_t axon_agent_reply_prompt(axon_client_t *client,
                                      const char *host_device_id,
                                      const char *ask_id,
                                      const char *reply_json,
                                      axon_error_t *out_err);

axon_status_t axon_agent_cancel_task(axon_client_t *client,
                                     const char *host_device_id,
                                     const char *task_id,
                                     axon_error_t *out_err);

#ifdef __cplusplus
}
#endif

#endif
