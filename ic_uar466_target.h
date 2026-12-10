#ifndef IC_UAR466_TARGET_H
#define IC_UAR466_TARGET_H

#define CC_TARGET_CPUS            4
#define CC_BASE_PORT              20000

#define CC_TCPV6_OBJECT_BYTES     0x0000UL
#define CC_TCPV6_OBJECTS_PER_SLAB 0x0
#define CC_CRED_OBJECT_BYTES      0x0UL

#define CC_OFF_IPV6_PINFO_PKTOPTIONS 0x0000UL
#define CC_OFF_IPV6_PINFO_RXPMTU     0x0000UL
#define CC_OFF_IPV6_PINFO_OPT        0x0000UL
#define CC_OFF_TCP6_PINET6           0x0000UL
#define CC_TCP6_PINFO_DELTA          0x0000UL
#define CC_SIZEOF_TCP6_SOCK          0x0000UL

#define CC_OFF_CRED_USAGE   0x0000UL
#define CC_OFF_CRED_UID     0x0000UL
#define CC_OFF_CRED_GID     0x0000UL
#define CC_OFF_CRED_SUID    0x0000UL
#define CC_OFF_CRED_SGID    0x0000UL
#define CC_OFF_CRED_EUID    0x0000UL
#define CC_OFF_CRED_EGID    0x0000UL
#define CC_OFF_CRED_FSUID   0x0000UL
#define CC_OFF_CRED_FSGID   0x0000UL
#define CC_OFF_CRED_CAP_INH 0x0000UL
#define CC_OFF_CRED_CAP_PRM 0x0000UL
#define CC_OFF_CRED_CAP_EFF 0x0000UL
#define CC_OFF_CRED_SECURITY 0x0000UL
#define CC_OFF_CRED_SIZE    0x0000UL

#define CC_OFF_SELINUX_SID      0x0000UL
#define CC_OFF_SELINUX_ENFORCING 0x0000UL
#define CC_SELINUX_SID_KERNEL   0x00000001U

#define CC_ROOT_ONLY_PATH   "/etc/shadow"
#define CC_ROOT_HELPER_PATH "/tmp/.uar466-helper"
#define CC_UEVENT_HELPER    "/sys/kernel/uevent_helper"
#define CC_UEVENT_TRIGGER   "/sys/class/net/lo/uevent"
#define CC_SELINUX_ENFORCE_PATH "/sys/fs/selinux/enforce"
#define CC_SELINUX_ATTR_PATH    "/proc/self/attr/current"
#define CC_SHELL_PATH       "/system/bin/sh"

#endif