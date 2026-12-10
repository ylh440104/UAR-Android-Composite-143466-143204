#ifndef IC_UAR204_TARGET_H
#define IC_UAR204_TARGET_H

#define UAR_TARGET_CPUS                 4
#define UAR_KERNEL_TAG                  0xffffULL
#define UAR_KASLR_ALIGN                 0x200000ULL
#define UAR_KASLR_MAX_SLIDE             0x40000000ULL

#define UAR_STOCK_ANON_PIPE_BUF_OPS     0x0UL
#define UAR_STOCK_COMMIT_CREDS          0x0UL
#define UAR_STOCK_ROOT_USER             0x0UL
#define UAR_STOCK_INIT_USER_NS          0x0UL
#define UAR_STOCK_INIT_UCOUNTS          0x0UL
#define UAR_STOCK_INIT_GROUPS           0x0UL
#define UAR_STOCK_SECURITY              0x0UL
#define UAR_STOCK_SELINUX_STATE         0x0UL

#define UAR_OFF_SKB_DESTRUCTOR          0x0000U
#define UAR_OFF_SKB_SK                  0x0000U
#define UAR_OFF_SKB_HEAD                0x0000U
#define UAR_OFF_SKB_DATA                0x0000U
#define UAR_OFF_SKB_TRUESIZE            0x0000U
#define UAR_OFF_SKB_USERS               0x0000U

#define UAR_OFF_CRED_USAGE              0x0000U
#define UAR_OFF_CRED_UID                0x0000U
#define UAR_OFF_CRED_GID                0x0000U
#define UAR_OFF_CRED_EUID               0x0000U
#define UAR_OFF_CRED_EGID               0x0000U
#define UAR_OFF_CRED_FSUID              0x0000U
#define UAR_OFF_CRED_FSGID              0x0000U
#define UAR_OFF_CRED_CAP_INH            0x0000U
#define UAR_OFF_CRED_CAP_PRM            0x0000U
#define UAR_OFF_CRED_CAP_EFF            0x0000U
#define UAR_OFF_CRED_CAP_BSET           0x0000U
#define UAR_OFF_CRED_SECURITY           0x0000U
#define UAR_OFF_CRED_USER               0x0000U
#define UAR_OFF_CRED_USER_NS            0x0000U
#define UAR_OFF_CRED_UCOUNTS            0x0000U
#define UAR_OFF_CRED_GROUP_INFO         0x0000U
#define UAR_SIZEOF_CRED                 0x0000U

#define UAR_OFF_SELINUX_SID             0x0000U
#define UAR_OFF_SELINUX_OSID            0x0000U
#define UAR_OFF_SELINUX_EXEC_SID        0x0000U
#define UAR_OFF_SELINUX_ENFORCING       0x0000U
#define UAR_SIZEOF_TASK_SECURITY        0x0000U
#define UAR_SELINUX_SID_KERNEL          0x00000001U

#define UAR_SKB_FCLONE_BYTES            0x0000U
#define UAR_MSG_MSG_HEADER              0x0000U
#define UAR_FAKE_OBJECT_OFFSET          0x0000U
#define UAR_MSG_MSG_TYPE_OFFSET         0x0000U

#define UAR_CAP_FULLSET                 0x1ffffffffffULL

#define UAR_SHELL_PATH                  "/system/bin/sh"
#define UAR_SELINUX_ENFORCE_PATH        "/sys/fs/selinux/enforce"
#define UAR_SELINUX_ATTR_PATH           "/proc/self/attr/current"

#endif