#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *what) {
	fprintf(stderr, "wrap: %s: %s\n", what, strerror(errno));
	exit(1);
}

static void run(char **args, int count) {
	const char *wrapper = getenv("MESON_EXE_WRAPPER");
	char *words = strdup(wrapper ? wrapper : "");
	char **command = calloc(strlen(words) + (size_t)count + 1, sizeof *command);
	if (!words || !command)
		die("memory");
	int n = 0;
	for (char *word = strtok(words, " "); word; word = strtok(NULL, " "))
		command[n++] = word;
	for (int i = 0; i < count; i++)
		command[n++] = args[i];
	execvp(command[0], command);
	die(command[0]);
}

static void expect(char **args, int count, const char *want) {
	int ends[2];
	if (pipe(ends))
		die("pipe");
	fflush(NULL);
	pid_t child = fork();
	if (child < 0)
		die("fork");
	if (!child) {
		if (dup2(ends[1], 1) < 0 || dup2(ends[1], 2) < 0)
			die("dup2");
		close(ends[0]);
		close(ends[1]);
		run(args, count);
	}
	close(ends[1]);
	char got[4096];
	size_t length = 0;
	ssize_t part;
	while (length < sizeof got - 1 &&
	       (part = read(ends[0], got + length, sizeof got - 1 - length)) > 0)
		length += (size_t)part;
	got[length] = 0;
	close(ends[0]);
	int status;
	if (waitpid(child, &status, 0) != child)
		die("waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		fprintf(stderr, "wrap: %s ended with status %#x\n%s", args[0], status, got);
		exit(1);
	}
	if (length != strlen(want) || memcmp(got, want, length)) {
		fprintf(stderr, "wrap: expected\n%sbut got\n%s", want, got);
		exit(1);
	}
}

static const char *const zones[][2] = {
	{"UTC0", "UTC UTC 0 0\nUTC offset: 0:00\n"},
	{"GMT0", "GMT GMT 0 0\nUTC offset: 0:00\n"},
	{":UTC0", "UTC UTC 0 0\nUTC offset: 0:00\n"},
	{"EST+5", "EST EST 18000 0\nUTC offset: -5:00\n"},
	{"EET-2", "EET EET -7200 0\nUTC offset: 2:00\n"},
	{"<+03>-03", "+03 +03 -10800 0\nUTC offset: 3:00\n"},
	{"NPT-05:45", "NPT NPT -20700 0\nUTC offset: 5:45\n"},
	{"NST+03:30NDT", "NST NDT 12600 1\nUTC offset: -2:30\n"},
	{"NZST-12NZDT-13,M9.5.0,M4.1.0/3", "NZST NZDT -43200 1\nUTC offset: 12:00\n"},
	{"<PST-8>+8<PDT-7>+7", "PST-8 PDT-7 28800 1\nUTC offset: -7:00\n"},
	{"<PST-8>+8<PDT-7>+7,M3.2.0,M11.1.0", "PST-8 PDT-7 28800 1\nUTC offset: -7:00\n"},
};

int main(int argc, char **argv) {
	if (argc < 3) {
		fprintf(stderr, "usage: wrap env|tz|error|error_at_line [NAME=value]... <program> [argument]...\n");
		return 1;
	}
	const char *how = argv[1];
	char **args = argv + 2;
	int count = argc - 2;
	if (!strcmp(how, "env")) {
		for (; count && strchr(*args, '='); args++, count--)
			if (putenv(*args))
				die(*args);
		if (!count) {
			fprintf(stderr, "wrap: no program\n");
			return 1;
		}
		run(args, count);
	}
	if (!strcmp(how, "tz")) {
		for (size_t i = 0; i < sizeof zones / sizeof *zones; i++) {
			if (setenv("TZ", zones[i][0], 1))
				die("setenv");
			expect(args, count, zones[i][1]);
		}
		return 0;
	}
	char want[4096];
	const char *line = !strcmp(how, "error_at_line") ? ":error_at_line:5" : !strcmp(how, "error") ? "" : NULL;
	if (!line) {
		fprintf(stderr, "wrap: no check named %s\n", how);
		return 1;
	}
	int length = snprintf(want, sizeof want, "%s%s: test: error: Invalid argument (EINVAL)\n", args[0], line);
	if (length < 0 || (size_t)length >= sizeof want)
		return 1;
	expect(args, 1, want);
	return 0;
}
