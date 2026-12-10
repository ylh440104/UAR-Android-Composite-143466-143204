#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static int uar_combo_domain_ok(void)
{
	char buffer[160];
	ssize_t got;
	int fd;

	fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	got = read(fd, buffer, sizeof(buffer) - 1);
	close(fd);
	if (got <= 0)
		return 0;
	buffer[got] = 0;
	return strstr(buffer, "kernel") != NULL;
}

#include "ic_uar466_target.h"
#include "ic_uar204_target.h"
#include "stage466.inc"
#include "stage204.inc"

int main(int argc, char **argv)
{
	int r;

	setvbuf(stdout, NULL, _IONBF, 0);
	r = uar466_stage(argc, argv);
	if (r != 0 && getuid() != 0 && geteuid() != 0)
		return 2;
	r = uar204_stage();
	return r;
}
