// SPDX-License-Identifier: GPL-3.0-or-later

// issetugid() as XNU keeps it: every exec clears the taint, and a set-ID image sets it again
// only where it changes the effective id (exec_handle_sugid); a set-ID call that changes the
// credential sets it too, until the next exec.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern int issetugid(void);

static int expect(const char* what, int want) {
	int tainted = issetugid();
	printf("%s issetugid=%d\n", what, tainted);
	assert(tainted == want);
	return 0;
}

// Runs this binary again as `role`, and whether it ended well.
static int run(const char* self, const char* role) {
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		execl(self, self, role, (char*)NULL);
		perror("execl");
		_exit(127);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0) {
		perror("waitpid");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("%s failed status=%d\n", role, status);
		return 1;
	}
	return 0;
}

int main(int argc, char** argv) {
	const char* self = argv[0];
	if (argc > 1 && strcmp(argv[1], "same-owner") == 0) return expect("setuid image of its own euid", 0);
	if (argc > 1 && strcmp(argv[1], "plain") == 0) return expect("plain image after a tainted one", 0);
	if (argc > 1 && strcmp(argv[1], "setid") == 0) {
		expect("setuid image of another owner", 1);
		// This process's euid owns the image now: it takes its bit off, and the exec of a
		// plain image clears the taint.
		if (chmod(self, 0755) != 0) {
			perror("chmod plain");
			return 1;
		}
		execl(self, self, "plain", (char*)NULL);
		perror("execl plain");
		return 127;
	}

	expect("start", 0);

	// The guest test runner starts as root. Mark this on-disk test binary setuid, owned by
	// root and then by daemon (1), and exec it.
	if (geteuid() == 0 && self[0] == '/') {
		pid_t pid = fork();
		if (pid == 0) {
			if (setuid(0) != 0) _exit(2);
			expect("setuid to the ids it has", 0);
			if (seteuid(1) != 0) _exit(3);
			expect("seteuid to another", 1);
			_exit(0);
		}
		int status = 0;
		if (pid < 0 || waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			printf("set-ID calls failed status=%d\n", status);
			return 1;
		}
		// Whatever happens, the binary is root's and plain again for the next run.
		int failed = 0;
		if (chown(self, 0, -1) != 0 || chmod(self, 04755) != 0) {
			perror("chmod setuid root");
			failed = 1;
		}
		if (!failed) failed = run(self, "same-owner");
		if (!failed && (chown(self, 1, -1) != 0 || chmod(self, 04755) != 0)) {
			perror("chmod setuid daemon");
			failed = 1;
		}
		if (!failed) failed = run(self, "setid");
		if (chown(self, 0, -1) != 0 || chmod(self, 0755) != 0) {
			perror("chmod restore");
			failed = 1;
		}
		if (failed) return 1;
	}

	printf("done\n");
	return 0;
}
