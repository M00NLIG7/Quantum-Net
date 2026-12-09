#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HEADER_LIMIT 8192
#define PAYLOAD_LIMIT 1048576
#define REQUEST_LIMIT 16384

struct request {
    char run[97], case_id[97], host[32], server_name[64], share[32];
    int trial, port, deadline_ms, connections, server, groups[3], group_count, mss;
};
struct events { struct request *request; double start; int sequence; };
struct observation { struct events *events; int connection, hrr, failed; size_t retained; };
static int timed_out;

static double monotonic_ms(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) exit(2);
    return value.tv_sec * 1000.0 + value.tv_nsec / 1000000.0;
}
static struct json_object *object(void) {
    struct json_object *value = json_object_new_object();
    if (!value) exit(2);
    return value;
}
static void string_value(struct json_object *value, const char *key, const char *text) {
    json_object_object_add(value, key, text ? json_object_new_string(text) : NULL);
}
static void integer(struct json_object *value, const char *key, int64_t number) {
    json_object_object_add(value, key, json_object_new_int64(number));
}
static void boolean(struct json_object *value, const char *key, int condition) {
    json_object_object_add(value, key, json_object_new_boolean(condition));
}
static void duration(struct json_object *value, double started) {
    json_object_object_add(value, "duration_ms", json_object_new_double(monotonic_ms() - started));
}
static void emit(struct events *events, const char *kind, struct json_object *content) {
    struct json_object *value = object();
    string_value(value, "schema", "quantum-net.tls-event/v1");
    string_value(value, "run_id", events->request->run);
    string_value(value, "case_id", events->request->case_id);
    integer(value, "trial", events->request->trial);
    string_value(value, "role", events->request->server ? "server" : "client");
    integer(value, "sequence", ++events->sequence);
    string_value(value, "kind", kind);
    json_object_object_add(value, "elapsed_ms", json_object_new_double(monotonic_ms() - events->start));
    json_object_object_add(value, "content", content);
    if (fputs(json_object_to_json_string_ext(value, JSON_C_TO_STRING_PLAIN), stdout) == EOF ||
        fputc('\n', stdout) == EOF || fflush(stdout) != 0) exit(2);
    json_object_put(value);
}
static int text_field(struct json_object *root, const char *key, char *out, size_t capacity) {
    struct json_object *value;
    if (!json_object_object_get_ex(root, key, &value) || !json_object_is_type(value, json_type_string)) return 0;
    const char *text = json_object_get_string(value);
    size_t size = (size_t)json_object_get_string_len(value);
    if (size >= capacity || strlen(text) != size) return 0;
    memcpy(out, text, size + 1);
    return 1;
}
static int number_field(struct json_object *root, const char *key, int low, int high, int *out) {
    struct json_object *value;
    if (!json_object_object_get_ex(root, key, &value) || !json_object_is_type(value, json_type_int)) return 0;
    int64_t number = json_object_get_int64(value);
    if (number < low || number > high) return 0;
    *out = (int)number;
    return 1;
}
static int valid_id(const char *value) {
    if (!isalnum((unsigned char)value[0])) return 0;
    for (const unsigned char *p = (const unsigned char *)value; *p; p++)
        if (!isalnum(*p) && *p != '_' && *p != '-') return 0;
    return 1;
}
static const char *group_name(int group) {
    switch (group) { case 4588: return "X25519MLKEM768"; case 29: return "X25519"; case 23: return "P-256"; default: return NULL; }
}
/* json-c replaces duplicate keys. After grammar validation, count syntactic
   top-level members as well as unique parsed keys to reject ambiguous controls. */
static size_t member_count(const char *buffer, size_t length) {
    int quoted=0, escaped=0, depth=0;
    size_t count=0;
    for (size_t i=0;i<length;i++) {
        char ch=buffer[i];
        if (quoted) {
            if (escaped) escaped=0;
            else if (ch=='\\') escaped=1;
            else if (ch=='\"') quoted=0;
        } else if (ch=='\"') quoted=1;
        else if (ch=='{') depth++;
        else if (ch=='}') depth--;
        else if (ch==':' && depth==1) count++;
    }
    return count;
}
static int read_request(struct request *request) {
    char buffer[REQUEST_LIMIT + 2];
    size_t count = fread(buffer, 1, REQUEST_LIMIT + 1, stdin);
    if (ferror(stdin) || !count || count > REQUEST_LIMIT) return 0;
    struct json_tokener *parser = json_tokener_new_ex(16);
    if (!parser) return 0;
    json_tokener_set_flags(parser, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
    struct json_object *root = json_tokener_parse_ex(parser, buffer, (int)count);
    size_t consumed = json_tokener_get_parse_end(parser);
    while (consumed < count && isspace((unsigned char)buffer[consumed])) consumed++;
    int valid = json_tokener_get_error(parser) == json_tokener_success && consumed == count &&
        root && json_object_is_type(root, json_type_object) && json_object_object_length(root) == 13 && member_count(buffer,count) == 13;
    json_tokener_free(parser);
    if (!valid) { if (root) json_object_put(root); return 0; }
    char schema[64], role[16];
    valid = text_field(root, "schema", schema, sizeof(schema)) && !strcmp(schema, "quantum-net.tls-adapter-request/v1") &&
        text_field(root, "run_id", request->run, sizeof(request->run)) && valid_id(request->run) &&
        text_field(root, "case_id", request->case_id, sizeof(request->case_id)) && valid_id(request->case_id) &&
        text_field(root, "role", role, sizeof(role)) && !strcmp(role, request->server ? "server" : "client") &&
        text_field(root, "host", request->host, sizeof(request->host)) &&
        text_field(root, "server_name", request->server_name, sizeof(request->server_name)) &&
        (!strcmp(request->server_name, "server.pilot.invalid") || !strcmp(request->server_name, "wrong.pilot.invalid")) &&
        text_field(root, "initial_share", request->share, sizeof(request->share)) &&
        (!strcmp(request->share, "default") || (!request->server && !strcmp(request->share, "x25519_only"))) &&
        number_field(root, "trial", 1, 100, &request->trial) && number_field(root, "port", 1024, 65535, &request->port) &&
        number_field(root, "deadline_ms", 1, 30000, &request->deadline_ms) &&
        number_field(root, "connections", 1, request->server ? 3 : 1, &request->connections);
    struct in_addr address;
    if (inet_pton(AF_INET, request->host, &address) != 1) valid = 0;
    else {
        uint32_t ip = ntohl(address.s_addr);
        if (!((ip >> 24) == 10 || (ip >> 24) == 127 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8 || (request->server && ip == 0))) valid = 0;
    }
    struct json_object *groups;
    if (!json_object_object_get_ex(root, "groups", &groups) || !json_object_is_type(groups, json_type_array)) valid = 0;
    else {
        size_t length = json_object_array_length(groups);
        if (!length || length > 3) valid = 0;
        else for (size_t i = 0; i < length; i++) {
            struct json_object *value = json_object_array_get_idx(groups, i);
            int64_t group = json_object_get_int64(value);
            if (!json_object_is_type(value, json_type_int) || group < 0 || group > 65535 || !group_name((int)group)) valid = 0;
            request->groups[i] = (int)group;
            for (size_t j = 0; j < i; j++) if (request->groups[j] == request->groups[i]) valid = 0;
            request->group_count = (int)length;
        }
    }
    struct json_object *mss;
    if (!json_object_object_get_ex(root,"mss",&mss)) valid=0;
    else if (!json_object_is_type(mss,json_type_null)) {
        if (!json_object_is_type(mss,json_type_int) || json_object_get_int64(mss)!=512) valid=0;
        else request->mss=512;
    }
    if (!strcmp(request->share, "x25519_only") &&
        !(request->group_count == 2 && request->groups[0] == 4588 && request->groups[1] == 29)) valid = 0;
    json_object_put(root);
    return valid;
}
static int wait_socket(int fd, short events, double deadline) {
    for (;;) {
        double left = deadline - monotonic_ms();
        if (left <= 0) { timed_out = 1; return 0; }
        struct pollfd item = { .fd = fd, .events = events };
        int result = poll(&item, 1, (int)left + 1);
        if (result > 0) return 1;
        if (result == 0) { timed_out = 1; return 0; }
        if (errno != EINTR) return 0;
    }
}
static int nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
static int tls_wait(SSL *ssl, int result, double deadline) {
    int error = SSL_get_error(ssl, result);
    if (error == SSL_ERROR_WANT_READ) return wait_socket(SSL_get_fd(ssl), POLLIN, deadline);
    if (error == SSL_ERROR_WANT_WRITE) return wait_socket(SSL_get_fd(ssl), POLLOUT, deadline);
    return 0;
}
/* Error queues are per-thread, not per SSL object. A rejected probe must not
   poison the next sanity connection's SSL_get_error classification. */
static int handshake(SSL *ssl, int server, double deadline) {
    for (;;) {
        ERR_clear_error();
        int result = server ? SSL_accept(ssl) : SSL_connect(ssl);
        if (result == 1) return 1;
        if (!tls_wait(ssl, result, deadline)) return 0;
    }
}
static ssize_t read_tls(SSL *ssl, void *buffer, size_t size, double deadline) {
    for (;;) {
        size_t count = 0;
        ERR_clear_error();
        int result = SSL_read_ex(ssl, buffer, size, &count);
        if (result == 1) return (ssize_t)count;
        if (SSL_get_error(ssl, result) == SSL_ERROR_ZERO_RETURN) return 0;
        if (!tls_wait(ssl, result, deadline)) return -1;
    }
}
static ssize_t write_tls(SSL *ssl, const void *buffer, size_t size, double deadline, size_t *written) {
    size_t total = 0;
    while (total < size) {
        size_t count = 0;
        ERR_clear_error();
        int result = SSL_write_ex(ssl, (const unsigned char *)buffer + total, size - total, &count);
        if (result == 1) { if (!count) return -1; total += count; *written += count; }
        else if (!tls_wait(ssl, result, deadline)) return -1;
    }
    return (ssize_t)total;
}
static char *hex_bytes(const unsigned char *bytes, size_t size) {
    static const char alphabet[] = "0123456789abcdef";
    char *text = malloc(size * 2 + 1);
    if (!text) exit(2);
    for (size_t i = 0; i < size; i++) { text[2*i] = alphabet[bytes[i] >> 4]; text[2*i+1] = alphabet[bytes[i] & 15]; }
    text[size*2] = 0;
    return text;
}
static void message(int write_p, int version, int content_type, const void *data, size_t size, SSL *ssl, void *arg) {
    (void)version; (void)ssl;
    struct observation *seen = arg;
    const unsigned char *bytes = data;
    if (content_type == SSL3_RT_ALERT && size == 2) {
        struct json_object *value = object();
        integer(value, "connection", seen->connection);
        string_value(value, "direction", write_p ? "sent" : "received");
        integer(value, "level", bytes[0]); integer(value, "description", bytes[1]);
        emit(seen->events, "alert", value);
    }
    if (content_type != SSL3_RT_HANDSHAKE || size < 4 || (bytes[0] != 1 && bytes[0] != 2)) return;
    if (size > 65536 || seen->retained + size > 131072) { seen->failed = 1; return; }
    seen->retained += size;
    static const unsigned char hrr[32] = {0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c};
    if (bytes[0] == 2 && size >= 38 && !memcmp(bytes + 6, hrr, 32)) seen->hrr = 1;
    char *hex = hex_bytes(bytes, size);
    struct json_object *value = object();
    integer(value, "connection", seen->connection);
    string_value(value, "direction", write_p ? "sent" : "received");
    integer(value, "type", bytes[0]); string_value(value, "hex", hex);
    free(hex); emit(seen->events, "handshake_message", value);
}
static const char *rejection(SSL *ssl) {
    if (timed_out) return "transport_timeout";
    long result = SSL_get_verify_result(ssl);
    if (result == X509_V_ERR_HOSTNAME_MISMATCH) return "hostname_mismatch";
    if (result == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || result == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN ||
        result == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT || result == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE) return "unknown_ca";
    if (result != X509_V_OK) return "certificate_invalid";
    return "tls_rejected";
}
static void handshake_event(SSL *ssl, struct observation *seen, int success, double started) {
    struct json_object *value = object();
    int server = seen->events->request->server;
    const char *reason = seen->failed ? "evidence_limit" : success ? "ok" : rejection(ssl);
    string_value(value, "outcome", seen->failed ? "unknown" : success ? "established" : timed_out ? "timeout" : "rejected");
    string_value(value, "reason", reason); integer(value, "connection", seen->connection); duration(value, started);
    const char *fields[] = {"tls","cipher","group_id","group_name","hrr","resumed","authentication","certificate_sha256"};
    for (size_t i=0; i<sizeof(fields)/sizeof(fields[0]); i++) json_object_object_add(value, fields[i], NULL);
    string_value(value, "chain", server ? "not_applicable" : "unknown");
    string_value(value, "name", server ? "not_applicable" : "unknown");
    if (!strcmp(reason,"hostname_mismatch")) string_value(value,"name","rejected");
    if (!strcmp(reason,"unknown_ca") || !strcmp(reason,"certificate_invalid")) string_value(value,"chain","rejected");
    if (success && !seen->failed) {
        const char *protocol = SSL_get_version(ssl);
        string_value(value, "tls", !strcmp(protocol,"TLSv1.3") ? "1.3" : protocol);
        string_value(value, "cipher", SSL_get_cipher_name(ssl));
        const char *group = SSL_get0_group_name(ssl);
        int id = 0;
        if (group) {
            if (!strcasecmp(group,"X25519MLKEM768")) id=4588;
            else if (!strcasecmp(group,"X25519")) id=29;
            else if (!strcmp(group,"prime256v1") || !strcmp(group,"secp256r1") || !strcmp(group,"P-256")) id=23;
        }
        if (id) { integer(value,"group_id",id); string_value(value,"group_name",group_name(id)); }
        boolean(value,"hrr",seen->hrr); boolean(value,"resumed",SSL_session_reused(ssl));
        if (!server && SSL_get_verify_result(ssl)==X509_V_OK) { string_value(value,"chain","verified"); string_value(value,"name","verified"); }
        X509 *certificate = server ? SSL_get_certificate(ssl) : SSL_get0_peer_certificate(ssl);
        if (certificate) {
            unsigned char digest[EVP_MAX_MD_SIZE]; unsigned int length=0;
            if (X509_digest(certificate,EVP_sha256(),digest,&length)==1) {
                char *hex=hex_bytes(digest,length); string_value(value,"certificate_sha256",hex); free(hex);
            }
            EVP_PKEY *key=X509_get0_pubkey(certificate);
            char curve[80]; size_t length_name=0;
            int p256=key && EVP_PKEY_is_a(key,"EC") && EVP_PKEY_get_group_name(key,curve,sizeof(curve),&length_name)==1 &&
                (!strcmp(curve,"prime256v1") || !strcmp(curve,"P-256"));
            string_value(value,"authentication",p256 ? "classical-ecdsa-p256" : "other");
        }
    }
    emit(seen->events,"handshake",value);
}
static ssize_t header(SSL *ssl, char *buffer, double deadline, size_t *received) {
    size_t count=0;
    while (count<HEADER_LIMIT) {
        ssize_t got=read_tls(ssl,buffer+count,1,deadline);
        if (got!=1) return -1;
        count++; (*received)++;
        if (count>=4 && !memcmp(buffer+count-4,"\r\n\r\n",4)) { buffer[count]=0; return (ssize_t)count; }
    }
    return -1;
}
static int application(SSL *ssl, int server, const unsigned char *payload, size_t length, double deadline, size_t *sent, size_t *received) {
    char headers[HEADER_LIMIT+1];
    if (server) {
        ssize_t count=header(ssl,headers,deadline,received);
        if (count<0) return 0;
        *received=(size_t)count;
        if (strncmp(headers,"GET / HTTP/1.0\r\n",16)) return 0;
        int size=snprintf(headers,sizeof(headers),"HTTP/1.0 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",length);
        if (size<0 || (size_t)size>=sizeof(headers)) return 0;
        /* The pinned sanity probe consumes one application record for the small fixture. */
        unsigned char *response=malloc((size_t)size+length);
        if (!response) return 0;
        memcpy(response,headers,(size_t)size);
        memcpy(response+(size_t)size,payload,length);
        int written=write_tls(ssl,response,(size_t)size+length,deadline,sent);
        free(response);
        if (written<0) return 0;
        return 1;
    }
    const char request[]="GET / HTTP/1.0\r\n\r\n";
    if (write_tls(ssl,request,sizeof(request)-1,deadline,sent)<0) return 0;
    *sent=sizeof(request)-1;
    ssize_t count=header(ssl,headers,deadline,received);
    if (count<0) return 0;
    *received=(size_t)count;
    if (strncmp(headers,"HTTP/1.0 200 OK\r\n",17)) return 0;
    char *line=strstr(headers,"\r\n")+2;
    long content_length=-1;
    while (*line && strncmp(line,"\r\n",2)) {
        char *end=strstr(line,"\r\n");
        if (!end) return 0;
        *end=0;
        if (!strncasecmp(line,"Content-Length:",15)) {
            if (content_length!=-1) return 0;
            char *last, *first=line+15;
            while (isspace((unsigned char)*first)) first++;
            errno=0; content_length=strtol(first,&last,10);
            if (last==first) return 0;
            while (isspace((unsigned char)*last)) last++;
            if (errno || *last || content_length<0 || content_length>PAYLOAD_LIMIT) return 0;
        }
        line=end+2;
    }
    if (content_length<0 || (size_t)content_length!=length) return 0;
    unsigned char *body=malloc(length+1);
    if (!body) return 0;
    size_t total=0; int complete=0;
    while (total<length+1) {
        ssize_t got=read_tls(ssl,body+total,length+1-total,deadline);
        if (got<0) break;
        if (!got) { complete=1; break; }
        total+=(size_t)got;
    }
    *received+=total;
    int valid=complete && total==length && !memcmp(body,payload,length);
    free(body); return valid;
}
static SSL_CTX *context(struct request *request) {
    SSL_CTX *ctx=SSL_CTX_new(TLS_method());
    if (!ctx) return NULL;
    SSL_CTX_set_options(ctx,SSL_OP_NO_TICKET|SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_session_cache_mode(ctx,SSL_SESS_CACHE_OFF);
    if (!SSL_CTX_set_min_proto_version(ctx,TLS1_3_VERSION) || !SSL_CTX_set_max_proto_version(ctx,TLS1_3_VERSION) ||
        !SSL_CTX_set_num_tickets(ctx,0) || !SSL_CTX_set_max_early_data(ctx,0)) goto fail;
    char groups[128]="";
    if (!strcmp(request->share,"x25519_only")) strcpy(groups,"X25519MLKEM768:*X25519");
    /* Separate server tuples prevent a predicted classical share from outranking
       the configured hybrid preference merely to avoid an HRR. */
    else for (int i=0;i<request->group_count;i++) {
        if (i) strcat(groups,request->server ? "/" : ":");
        strcat(groups,group_name(request->groups[i]));
    }
    if (!SSL_CTX_set1_groups_list(ctx,groups)) goto fail;
    if (request->server) {
        if (SSL_CTX_use_certificate_chain_file(ctx,"/run/pilot/leaf.pem")!=1 ||
            SSL_CTX_use_PrivateKey_file(ctx,"/run/pilot/leaf.key",SSL_FILETYPE_PEM)!=1 || SSL_CTX_check_private_key(ctx)!=1) goto fail;
    } else {
        SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,NULL);
        if (SSL_CTX_load_verify_locations(ctx,"/run/pilot/ca.pem",NULL)!=1) goto fail;
    }
    return ctx;
fail:
    SSL_CTX_free(ctx); return NULL;
}
static int run(struct request *request) {
    struct events events={.request=request,.start=monotonic_ms(),.sequence=0};
    double deadline=events.start+request->deadline_ms;
    int exit_code=2, listener=-1, completed=0;
    unsigned char *payload=malloc(PAYLOAD_LIMIT+1);
    if (!payload) return 2;
    FILE *file=fopen("/run/pilot/payload.txt","rb");
    if (!file) { free(payload); return 2; }
    size_t length=fread(payload,1,PAYLOAD_LIMIT+1,file);
    int file_error=ferror(file); fclose(file);
    if (file_error || length>PAYLOAD_LIMIT) { free(payload); return 2; }
    SSL_CTX *ctx=context(request);
    if (!ctx) { free(payload); return 2; }
    struct sockaddr_in address={.sin_family=AF_INET,.sin_port=htons((uint16_t)request->port)};
    if (inet_pton(AF_INET,request->host,&address.sin_addr)!=1) goto cleanup;
    if (request->server) {
        listener=socket(AF_INET,SOCK_STREAM,0);
        int one=1;
        if (listener<0 || !nonblocking(listener) || setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)) ||
            (request->mss && setsockopt(listener,IPPROTO_TCP,TCP_MAXSEG,&request->mss,sizeof(request->mss))) ||
            bind(listener,(struct sockaddr *)&address,sizeof(address)) || listen(listener,4)) goto cleanup;
        struct json_object *ready=object(); string_value(ready,"address",request->host); integer(ready,"port",request->port); emit(&events,"ready",ready);
    }
    exit_code=0;
    for (int index=0;index<request->connections;index++) {
        timed_out=0;
        int fd=-1, connected=0, configuration_failed=0, actual_mss=0;
        double transport_start=monotonic_ms();
        if (request->server) {
            if (wait_socket(listener,POLLIN,deadline)) { fd=accept(listener,NULL,NULL); connected=fd>=0 && nonblocking(fd); }
        } else {
            fd=socket(AF_INET,SOCK_STREAM,0);
            if (fd>=0 && nonblocking(fd)) {
                if (request->mss && setsockopt(fd,IPPROTO_TCP,TCP_MAXSEG,&request->mss,sizeof(request->mss))) configuration_failed=1;
                int result=configuration_failed ? -1 : connect(fd,(struct sockaddr *)&address,sizeof(address));
                if (!result) connected=1;
                else if (!configuration_failed && errno==EINPROGRESS && wait_socket(fd,POLLOUT,deadline)) {
                    int error=0; socklen_t size=sizeof(error);
                    connected=!getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size) && !error;
                }
            }
        }
        if (connected) {
            socklen_t size=sizeof(actual_mss);
            if (getsockopt(fd,IPPROTO_TCP,TCP_MAXSEG,&actual_mss,&size)) { connected=0; configuration_failed=1; }
        }
        struct json_object *transport=object(); integer(transport,"connection",index); duration(transport,transport_start);
        if (connected) integer(transport,"mss",actual_mss); else json_object_object_add(transport,"mss",NULL);
        string_value(transport,"outcome",configuration_failed ? "unknown" : connected ? "established" : timed_out ? "timeout" : "rejected");
        string_value(transport,"reason",configuration_failed ? "required_capability_unavailable" : connected ? "ok" : timed_out ? "transport_timeout" : "connection_failed"); emit(&events,"transport",transport);
        if (!connected) {
            struct json_object *app=object(); integer(app,"connection",index);
            string_value(app,"outcome","not_sent"); string_value(app,"reason","not_attempted");
            integer(app,"bytes_sent",0); integer(app,"bytes_received",0);
            json_object_object_add(app,"sha256",NULL); json_object_object_add(app,"duration_ms",NULL);
            emit(&events,"application",app);
            if (fd>=0) close(fd);
            exit_code=configuration_failed ? 2 : 1;
            break;
        }
        SSL *ssl=SSL_new(ctx);
        if (!ssl) { close(fd); exit_code=2; break; }
        struct observation seen={.events=&events,.connection=index,.hrr=0,.failed=0,.retained=0};
        SSL_set_msg_callback(ssl,message); SSL_set_msg_callback_arg(ssl,&seen);
        int configured=SSL_set_fd(ssl,fd);
        if (!request->server) {
            SSL_set_hostflags(ssl,X509_CHECK_FLAG_NEVER_CHECK_SUBJECT|X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            configured=configured && SSL_set1_host(ssl,request->server_name) && SSL_set_tlsext_host_name(ssl,request->server_name);
        }
        if (!configured) { SSL_free(ssl); close(fd); exit_code=2; break; }
        double started=monotonic_ms();
        int success=handshake(ssl,request->server,deadline);
        handshake_event(ssl,&seen,success,started); completed++;
        struct json_object *app=object(); integer(app,"connection",index);
        size_t sent=0, received=0;
        if (success && !seen.failed) {
            started=monotonic_ms();
            int valid=application(ssl,request->server,payload,length,deadline,&sent,&received);
            duration(app,started); string_value(app,"outcome",valid ? "verified" : timed_out ? "unknown" : "mismatch");
            string_value(app,"reason",valid ? "ok" : timed_out ? "transport_timeout" : "application_mismatch");
            if (valid) {
                unsigned char digest[EVP_MAX_MD_SIZE]; unsigned int size=0;
                if (EVP_Digest(payload,length,digest,&size,EVP_sha256(),NULL)==1) {
                    char *hex=hex_bytes(digest,size); string_value(app,"sha256",hex); free(hex);
                } else { json_object_object_add(app,"sha256",NULL); exit_code=2; }
            } else { json_object_object_add(app,"sha256",NULL); exit_code=1; }
        } else {
            string_value(app,"outcome","not_sent"); string_value(app,"reason","not_attempted");
            json_object_object_add(app,"sha256",NULL); json_object_object_add(app,"duration_ms",NULL);
            exit_code=seen.failed ? 2 : 1;
        }
        integer(app,"bytes_sent",(int64_t)sent); integer(app,"bytes_received",(int64_t)received); emit(&events,"application",app);
        if (success) {
            for (;;) {
                ERR_clear_error();
                int closed=SSL_shutdown(ssl);
                if (closed>=0 || !tls_wait(ssl,closed,deadline)) break;
            }
        }
        SSL_free(ssl); close(fd);
        if (exit_code==2) break;
    }
    struct json_object *terminal=object(); integer(terminal,"connections",completed); integer(terminal,"exit",exit_code); string_value(terminal,"reason","finished"); emit(&events,"terminal",terminal);
cleanup:
    if (listener>=0) close(listener);
    SSL_CTX_free(ctx); free(payload);
    if (exit_code==2) fputs("adapter setup or evidence error\n",stderr);
    return exit_code;
}
static int describe_provider(OSSL_PROVIDER *provider, void *providers) {
    json_object_array_add(providers,json_object_new_string(OSSL_PROVIDER_get0_name(provider)));
    return 1;
}

int main(int argc, char **argv) {
    signal(SIGPIPE,SIG_IGN);
    if (argc!=2) { fputs("expected describe, serve or connect\n",stderr); return 2; }
    if (!strcmp(argv[1],"describe")) {
        struct json_object *value=object();
        SSL_CTX *context=SSL_CTX_new(TLS_method());
        if (!context) { json_object_put(value); return 2; }
        struct json_object *providers=json_object_new_array();
        if (!OSSL_PROVIDER_do_all(NULL,describe_provider,providers)) { SSL_CTX_free(context); json_object_put(providers); json_object_put(value); return 2; }
        json_object_object_add(value,"providers",providers);
        SSL_CTX_free(context);
        string_value(value,"schema","quantum-net.tls-adapter-description/v1"); string_value(value,"adapter","openssl"); string_value(value,"version",OpenSSL_version(OPENSSL_VERSION));
        string_value(value,"tls","TLS 1.3"); boolean(value,"initial_share_control",1); boolean(value,"group_observation",1); boolean(value,"hrr_observation",1); boolean(value,"session_tickets",0);
        struct json_object *groups=json_object_new_array(); json_object_array_add(groups,json_object_new_int(4588)); json_object_array_add(groups,json_object_new_int(29)); json_object_array_add(groups,json_object_new_int(23)); json_object_object_add(value,"groups",groups);
        puts(json_object_to_json_string_ext(value,JSON_C_TO_STRING_PLAIN)); json_object_put(value); return 0;
    }
    struct request request={0};
    if (!strcmp(argv[1],"serve")) request.server=1;
    else if (strcmp(argv[1],"connect")) { fputs("unknown adapter operation\n",stderr); return 2; }
    if (!read_request(&request)) { fputs("invalid adapter request\n",stderr); return 2; }
    return run(&request);
}
