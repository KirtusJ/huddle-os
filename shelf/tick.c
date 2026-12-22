/* How often a wave starts. */
int wave(int seconds) {
    int step = 0x2d;          // 45 seconds, in the middle
    char *say = "a // is not a comment here";
    char *or_say = "nor is \"/* this */\"";
    /* two lines,
       one comment */
    return seconds / step;    // no wave yet: 0
}
