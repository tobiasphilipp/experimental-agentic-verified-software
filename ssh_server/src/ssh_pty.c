/*
 * ssh_pty.c — minimal pseudo-terminal + process-relay primitives for the AdaSSH
 * server's interactive shell channel.  This is the server's only foreign code;
 * it does no cryptography.  forkpty(3) needs -lutil.
 */
#define _XOPEN_SOURCE 700
#include <pty.h>
#include <unistd.h>
#include <stdlib.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>

/* Open a PTY and fork an interactive shell on the slave side.
 * Returns the master fd (>= 0) and sets *child_pid, or -1 on failure. */
int ssh_pty_spawn_shell(int *child_pid, int rows, int cols)
{
   struct winsize ws;
   int master;
   pid_t pid;

   ws.ws_row = rows > 0 ? (unsigned short) rows : 24;
   ws.ws_col = cols > 0 ? (unsigned short) cols : 80;
   ws.ws_xpixel = 0;
   ws.ws_ypixel = 0;

   pid = forkpty(&master, NULL, NULL, &ws);
   if (pid < 0)
      return -1;

   if (pid == 0) {
      /* Child: become a shell with the slave PTY as the controlling tty. */
      setenv("TERM", "xterm-256color", 1);
      execl("/bin/bash", "-bash", (char *) NULL);
      execl("/bin/sh", "-sh", (char *) NULL);
      _exit(127);
   }

   *child_pid = (int) pid;
   return master;
}

/* Apply a new terminal window size (SSH window-change). */
int ssh_pty_set_winsize(int fd, int rows, int cols)
{
   struct winsize ws;
   ws.ws_row = (unsigned short) rows;
   ws.ws_col = (unsigned short) cols;
   ws.ws_xpixel = 0;
   ws.ws_ypixel = 0;
   return ioctl(fd, TIOCSWINSZ, &ws);
}

/* Block until fd1 and/or fd2 is readable (or hung up), or timeout_ms elapses.
 * Returns a bitmask: bit0 set => fd1 ready, bit1 set => fd2 ready; 0 on
 * timeout; -1 on error. */
int ssh_pty_poll2(int fd1, int fd2, int timeout_ms)
{
   struct pollfd p[2];
   int r, m = 0;

   p[0].fd = fd1; p[0].events = POLLIN; p[0].revents = 0;
   p[1].fd = fd2; p[1].events = POLLIN; p[1].revents = 0;

   r = poll(p, 2, timeout_ms);
   if (r < 0)
      return -1;
   if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) m |= 1;
   if (p[1].revents & (POLLIN | POLLHUP | POLLERR)) m |= 2;
   return m;
}

int ssh_pty_read(int fd, char *buf, int n)
{
   return (int) read(fd, buf, (size_t) n);
}

int ssh_pty_write(int fd, const char *buf, int n)
{
   return (int) write(fd, buf, (size_t) n);
}

/* Non-blocking reap.  Returns 1 and sets *status (exit code) if the child has
 * exited; 0 if still running. */
int ssh_pty_reap(int pid, int *status)
{
   int st;
   pid_t r = waitpid((pid_t) pid, &st, WNOHANG);
   if (r == (pid_t) pid) {
      *status = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
      return 1;
   }
   return 0;
}

void ssh_pty_close(int fd)
{
   close(fd);
}
