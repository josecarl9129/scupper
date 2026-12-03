/* ABI evidence: public SDK layouts and explicitly labelled private XNU pins. */
#define _DARWIN_C_SOURCE 1
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
_Static_assert(SOL_LOCAL == 0, "local level");
_Static_assert(LOCAL_PEERPID == 2, "peer pid option");
_Static_assert(sizeof(((struct sockaddr_un *)0)->sun_path) == 104, "unix path capacity");
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/kern_control.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <net/route.h>
#include <sys/ioctl.h>
#include "pf-rulesets-layout.h"
/* Private XNU wire declaration: not an independent SDK oracle. */
struct pfioc_token {
    uint64_t token, timestamp;
    int32_t pid;
    char proc_name[64];
} __attribute__((packed));
struct pfioc_tokens {
    int32_t size;
    union { void *buffer; struct pfioc_token *tokens; } __attribute__((aligned(8)));
};
#define DIOCGETSTARTERS _IOWR('D', 5, struct pfioc_tokens)
_Static_assert(sizeof(struct pfioc_token) == 84, "token stride");
_Static_assert(sizeof(struct pfioc_tokens) == 16, "tokens request");
_Static_assert(offsetof(struct pfioc_token, token) == 0, "token value");
_Static_assert(offsetof(struct pfioc_token, timestamp) == 8, "token timestamp");
_Static_assert(offsetof(struct pfioc_token, pid) == 16, "token pid");
_Static_assert(offsetof(struct pfioc_token, proc_name) == 20, "token name");
_Static_assert(offsetof(struct pfioc_tokens, buffer) == 8, "token buffer");
_Static_assert(DIOCGETSTARTERS == 0xC0104405UL, "starters ioctl");

/* Public SDKs do not ship proc_info_private.h. This API wire declaration
   is pinned to XNU bsd/sys/proc_info_private.h, proc_uniqidentifierinfo.
   Neither proc_bsdinfo nor extern_proc exposes p_idversion. */
struct proc_uniqidentifierinfo {
    uint8_t p_uuid[16];
    uint64_t p_uniqueid, p_puniqueid;
    int32_t p_idversion, p_orig_ppidversion;
    uint64_t p_reserve2, p_reserve3;
};
_Static_assert(sizeof(struct proc_uniqidentifierinfo) == 56, "identifier size");
_Static_assert(offsetof(struct proc_uniqidentifierinfo, p_idversion) == 32, "exec version offset");

#define BEGIN(type) printf("\"" #type "\":{\"size\":%zu,\"fields\":{", sizeof(struct type))
#define FIELD(type, field) printf("\"" #field "\":%zu", offsetof(struct type, field))
#define NEXT_FIELD(type, field) do { printf(",\"" #field "\":%zu", offsetof(struct type, field)); } while (0)
#define END() printf("}}")

/* Harness-only identity lookup. This keeps bootstrap restore signalling bound
   to microsecond process starts without introducing adapter process bindings. */
static int process_identity(const char *text) {
    char *end = NULL;
    errno = 0;
    long number = strtol(text, &end, 10);
    if (errno || !end || *end || number <= 1 || number > INT_MAX) {
        fprintf(stderr, "invalid process id\n");
        return 2;
    }
    struct proc_bsdinfo info = {0};
    int size = proc_pidinfo((int)number, PROC_PIDTBSDINFO, 0, &info, sizeof(info));
    if (size != (int)sizeof(info) || info.pbi_pid != (uint32_t)number) {
        int error = errno;
        printf("{\"error\":%d,\"returned\":%d}\n", error, size);
        fprintf(stderr, "proc_pidinfo(%ld): returned %d, expected %zu: %s\n",
                number, size, sizeof(info), strerror(error));
        return 3;
    }
    printf("{\"pid\":%u,\"ppid\":%u,\"pgid\":%u,\"status\":%u,\"start\":\"%" PRIu64 ":%" PRIu64 "\"}\n",
           info.pbi_pid, info.pbi_ppid, info.pbi_pgid, info.pbi_status,
           (uint64_t)info.pbi_start_tvsec, (uint64_t)info.pbi_start_tvusec);
    return ferror(stdout) ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--process-identity") == 0)
        return process_identity(argv[2]);
    if (argc != 1) {
        fprintf(stderr, "usage: abi-probe [--process-identity PID]\n");
        return 2;
    }
    _Static_assert(F_FULLFSYNC == 51, "full-sync command");
    printf("{\"F_FULLFSYNC\":%d,", F_FULLFSYNC);
    ruleset_layout();
    _Static_assert(sizeof(fstore_t) == 32, "fstore size");
    _Static_assert(offsetof(fstore_t, fst_flags) == 0, "fstore flags");
    _Static_assert(offsetof(fstore_t, fst_posmode) == 4, "fstore posmode");
    _Static_assert(offsetof(fstore_t, fst_offset) == 8, "fstore offset");
    _Static_assert(offsetof(fstore_t, fst_length) == 16, "fstore length");
    _Static_assert(offsetof(fstore_t, fst_bytesalloc) == 24, "fstore allocated");
    printf("\"fstore_t\":{\"size\":%zu,\"fields\":{\"fst_flags\":%zu,\"fst_posmode\":%zu,\"fst_offset\":%zu,\"fst_length\":%zu,\"fst_bytesalloc\":%zu}},", sizeof(fstore_t), offsetof(fstore_t, fst_flags), offsetof(fstore_t, fst_posmode), offsetof(fstore_t, fst_offset), offsetof(fstore_t, fst_length), offsetof(fstore_t, fst_bytesalloc));
    printf("\"DIOCGETSTARTERS\":%lu,", (unsigned long)DIOCGETSTARTERS);
    BEGIN(pfioc_token); FIELD(pfioc_token, token);
    NEXT_FIELD(pfioc_token, timestamp); NEXT_FIELD(pfioc_token, pid);
    NEXT_FIELD(pfioc_token, proc_name); END(); printf(",");
    BEGIN(pfioc_tokens); FIELD(pfioc_tokens, size);
    NEXT_FIELD(pfioc_tokens, buffer); END(); printf(",");
    BEGIN(kinfo_proc);
    FIELD(kinfo_proc, kp_proc); NEXT_FIELD(kinfo_proc, kp_eproc);
    NEXT_FIELD(kinfo_proc, kp_proc.p_pid); NEXT_FIELD(kinfo_proc, kp_proc.p_stat);
    NEXT_FIELD(kinfo_proc, kp_proc.p_starttime);
    NEXT_FIELD(kinfo_proc, kp_proc.p_starttime.tv_sec);
    NEXT_FIELD(kinfo_proc, kp_proc.p_starttime.tv_usec);
    NEXT_FIELD(kinfo_proc, kp_proc.p_comm); NEXT_FIELD(kinfo_proc, kp_proc.p_flag);
    NEXT_FIELD(kinfo_proc, kp_eproc.e_ppid); NEXT_FIELD(kinfo_proc, kp_eproc.e_pgid); END();
    printf(",\"MAXCOMLEN\":%d,\"P_TRANSLATED\":%d", MAXCOMLEN, P_TRANSLATED);
    printf(","); BEGIN(proc_bsdinfo);
    FIELD(proc_bsdinfo, pbi_uid); NEXT_FIELD(proc_bsdinfo, pbi_pid); NEXT_FIELD(proc_bsdinfo, pbi_ppid);
    NEXT_FIELD(proc_bsdinfo, pbi_pgid); NEXT_FIELD(proc_bsdinfo, pbi_comm);
    NEXT_FIELD(proc_bsdinfo, pbi_start_tvsec); NEXT_FIELD(proc_bsdinfo, pbi_start_tvusec); END();
    printf(","); BEGIN(proc_uniqidentifierinfo);
    FIELD(proc_uniqidentifierinfo, p_uuid);
    NEXT_FIELD(proc_uniqidentifierinfo, p_uniqueid);
    NEXT_FIELD(proc_uniqidentifierinfo, p_idversion); END();
    printf(","); BEGIN(proc_fdinfo);
    FIELD(proc_fdinfo, proc_fd); NEXT_FIELD(proc_fdinfo, proc_fdtype); END();
    printf(","); BEGIN(socket_fdinfo);
    FIELD(socket_fdinfo, pfi); NEXT_FIELD(socket_fdinfo, psi); NEXT_FIELD(socket_fdinfo, psi.soi_so); NEXT_FIELD(socket_fdinfo, psi.soi_kind); NEXT_FIELD(socket_fdinfo, psi.soi_type); NEXT_FIELD(socket_fdinfo, psi.soi_family); NEXT_FIELD(socket_fdinfo, psi.soi_options); NEXT_FIELD(socket_fdinfo, psi.soi_proto.pri_un.unsi_addr); NEXT_FIELD(socket_fdinfo, psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_path); NEXT_FIELD(socket_fdinfo, psi.soi_proto.pri_kern_ctl); NEXT_FIELD(socket_fdinfo, psi.soi_proto.pri_kern_ctl.kcsi_unit); NEXT_FIELD(socket_fdinfo, psi.soi_proto.pri_kern_ctl.kcsi_name); END();
    printf(",\"SOCKINFO_KERN_CTL\":%d", SOCKINFO_KERN_CTL);
    printf(",\"SOCKINFO_UN\":%d,\"PROX_FDTYPE_SOCKET\":%d,\"SO_ACCEPTCONN\":%d,\"UNIX_PATH_LEN\":%zu", SOCKINFO_UN, PROX_FDTYPE_SOCKET, SO_ACCEPTCONN, sizeof(((struct sockaddr_un *)0)->sun_path));
    printf(",\"SOL_LOCAL\":%d,\"LOCAL_PEERPID\":%d", SOL_LOCAL, LOCAL_PEERPID);
    printf(","); BEGIN(ctl_info);
    FIELD(ctl_info, ctl_id); NEXT_FIELD(ctl_info, ctl_name); END();
    printf(","); BEGIN(sockaddr_ctl);
    FIELD(sockaddr_ctl, sc_len); NEXT_FIELD(sockaddr_ctl, sc_family); NEXT_FIELD(sockaddr_ctl, ss_sysaddr);
    NEXT_FIELD(sockaddr_ctl, sc_id); NEXT_FIELD(sockaddr_ctl, sc_unit); NEXT_FIELD(sockaddr_ctl, sc_reserved); END();
    printf(","); BEGIN(proc_fileinfo);
    FIELD(proc_fileinfo, fi_status); END();
    printf(",\"CTLIOCGINFO\":%lu,\"PROC_FP_CLEXEC\":%d", (unsigned long)CTLIOCGINFO, PROC_FP_CLEXEC);
    printf(","); BEGIN(rt_msghdr2);
    FIELD(rt_msghdr2, rtm_msglen); NEXT_FIELD(rt_msghdr2, rtm_version);
    NEXT_FIELD(rt_msghdr2, rtm_addrs); NEXT_FIELD(rt_msghdr2, rtm_index); END();
    printf(","); BEGIN(kern_ctl_info);
    FIELD(kern_ctl_info, kcsi_id); NEXT_FIELD(kern_ctl_info, kcsi_reg_unit);
    NEXT_FIELD(kern_ctl_info, kcsi_unit); NEXT_FIELD(kern_ctl_info, kcsi_name); END();
    printf(","); BEGIN(vnode_info_path);
    FIELD(vnode_info_path, vip_vi); NEXT_FIELD(vnode_info_path, vip_path); END();
    printf("}\n");
    return ferror(stdout) ? 1 : 0;
}
