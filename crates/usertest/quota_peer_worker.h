/* Real exec-worker protocol, run in each independently thawed workspace. */
static int reads(void) {
    struct statfs s;
    CHECK(statfs("/tmp", &s) == 0 && s.f_bavail > 0);
    int in[2], out[2], status;
    CHECK(pipe(in) == 0 && pipe(out) == 0);
    int worker = fork();
    CHECK(worker >= 0);
    if (!worker) {
        CHECK(dup2(in[0], 0) == 0 && dup2(out[1], 1) == 1);
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        execle("/bin/jcode", "jcode", "server", "exec-worker", (char *)0,
               (char *[]){"LD_LIBRARY_PATH=/usr/lib", "HOME=/workspace", "JCODE_NO_TELEMETRY=1", NULL});
        _exit(127);
    }
    close(in[0]); close(out[1]);
    FILE *tx = fdopen(in[1], "w"), *rx = fdopen(out[0], "r");
    CHECK(tx && rx);
#ifndef WORKER_CALLS
#define WORKER_CALLS COUNT
#endif
    for (int i = 1; i <= WORKER_CALLS; ++i) {
        char expected[256], line[512];
        snprintf(expected, sizeof expected, "{\"type\":\"result\",\"id\":%d,\"output\":\"    1\\tframekernel-read-peer\\n\",\"title\":null,\"metadata\":null,\"images\":[],\"error\":null}\n", i);
        long long start = ns();
        CHECK(fprintf(tx, "{\"type\":\"call\",\"id\":%d,\"name\":\"read\",\"input\":{\"file_path\":\"/workspace/peer.txt\"},\"session_id\":\"quota\",\"message_id\":\"m\",\"tool_call_id\":\"t%d\",\"working_dir\":\"/workspace\"}\n", i, i) > 0 && fflush(tx) == 0 && fgets(line, sizeof line, rx));
        long long end = ns();
        CHECK(start >= 0 && end > start && strcmp(line, expected) == 0);
        printf("PEER-RPC worker=%d id=%d ok=1 ns=%lld\n", worker, i, end-start);
    }
    CHECK(fclose(tx) == 0 && fgetc(rx) == EOF && feof(rx) && fclose(rx) == 0);
    CHECK(waitpid(worker, &status, 0) == worker && WIFEXITED(status) && !WEXITSTATUS(status));
    printf("PEER-WORKER-END free_blocks_before=%lu\n", (unsigned long)s.f_bavail);
    return 0;
}
