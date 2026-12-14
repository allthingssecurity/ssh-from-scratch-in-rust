# War stories, chapter 8

1. **The exec that never started.** conch's first terminal session sent its pty-req, got CHANNEL_SUCCESS, sent the
   exec, and stopped with `asked for the shell or the command, got WindowAdjust { ours: 0, add: 2097152 }`. OpenSSH
   10.5p1's sshd sends a WINDOW_ADJUST for the whole window between the two yeses. Cause proved by the log line
   `<- type 93 (CHANNEL_WINDOW_ADJUST)` right after the exec went out. Fix: while waiting for a yes, conch adds any
   WINDOW_ADJUST to the box's window and keeps waiting.
2. **The terminal that vanished.** The first `conch drive` started conch directly on its pty, as the session leader.
   When conch exited, reading the pty's settings failed: `Inappropriate ioctl for device (os error 25)`. macOS takes
   a terminal away from every process holding it once its session leader exits. Fix: `conch drive-leader`, a small
   process that leads the pty's session, starts the program, reports how it ended on a pipe, and stays until drive
   has read the settings.
3. **The panic that printed nowhere.** The panic run's message went to conch's log file, because every session sent
   standard error there for `--log`. The panic run now has no `--log`, so its message lands on the screen, where a
   person would see it.
4. **`werase` is not `erase`.** `grep -o 'erase = ...'` on `stty -a` also caught `werase = ^W` (erase a word). The
   pattern now starts at the `; ` before the name.
