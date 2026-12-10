#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>

// 실습용 "문서 뷰어". payload.bin 을 읽어 객체를 만들고 명령을 실행한다.
//
//   파일 = "TCL1" + 레코드들.   레코드 = [종류 1바이트][길이 1바이트][내용]
//     'T' 내용 = 글자들(최대 40)           -> TextObj 를 만든다
//     'A' 내용 = [동작 번호][인자 문자열]  -> ActionObj 를 만든다 (번호 0=print, 1=upper)
//     'R' 내용 = [객체 번호]               -> 그 객체를 "동작"으로 실행한다
//     'P' 내용 = [객체 번호]               -> 그 객체를 "글"로 출력한다
//
// 버그: 'R' 과 'P' 가 객체 번호만 확인하고 객체의 종류(type)는 확인하지 않는다.
//       -DPATCHED 로 빌드하면 확인 코드가 들어간다 (type_lab_fixed.exe).

#define T_TEXT   1
#define T_ACTION 2
#define MAX_OBJ  16

typedef struct {            // 48바이트
    unsigned type;          // +0   T_TEXT
    unsigned len;           // +4   글자 수
    char     text[40];      // +8   파일에서 온 바이트 그대로
} TextObj;

typedef void (*ActionFn)(const char* arg);

typedef struct {            // 48바이트
    unsigned type;          // +0   T_ACTION
    char     name[16];      // +4   동작 이름
    ActionFn fn;            // +20  호출할 함수. 프로그램이 채운다 (파일에서 오지 않는다)
    char     arg[24];       // +24  함수에 넘길 문자열
} ActionObj;

static void* g_objs[MAX_OBJ];   // 종류와 상관없이 포인터만 모아 둔다
static unsigned g_count;

// ---- 파일로 고를 수 있는 동작은 이 둘뿐이다
void act_print(const char* arg) { printf("[print] %s\n", arg); }
void act_upper(const char* arg) {
    printf("[upper] ");
    for (; *arg; arg++) putchar(*arg >= 'a' && *arg <= 'z' ? *arg - 32 : *arg);
    printf("\n");
}
static const struct { const char* name; ActionFn fn; } g_actions[] = {
    { "print", act_print },
    { "upper", act_upper },
};

// ---- 개발자용 기능. g_actions 표에 없으므로 파일 형식으로는 고를 수 없다
void run_tool(const char* cmd) {
    printf("[tool] run: %s\n", cmd);
    WinExec(cmd, SW_SHOW);
}

static int add_obj(void* o, const char* kind) {
    if (g_count >= MAX_OBJ) { printf("too many objects\n"); free(o); return 0; }
    printf("obj #%u = %-6s @ %p\n", g_count, kind, o);
    g_objs[g_count++] = o;
    return 1;
}

static void new_text(const unsigned char* body, unsigned n) {
    TextObj* t;
    if (n > sizeof t->text) { printf("text too long (%u)\n", n); return; }   // 길이 검사는 있다
    t = (TextObj*)calloc(1, sizeof *t);
    t->type = T_TEXT;
    t->len = n;
    memcpy(t->text, body, n);
    add_obj(t, "TEXT");
}

static void new_action(const unsigned char* body, unsigned n) {
    ActionObj* a;
    if (n < 1 || body[0] >= sizeof g_actions / sizeof g_actions[0]) { printf("unknown action\n"); return; }
    if (n - 1 >= sizeof a->arg) { printf("argument too long (%u)\n", n - 1); return; }
    a = (ActionObj*)calloc(1, sizeof *a);
    a->type = T_ACTION;
    strcpy(a->name, g_actions[body[0]].name);
    a->fn = g_actions[body[0]].fn;          // 함수 주소는 표에서만 온다
    memcpy(a->arg, body + 1, n - 1);
    add_obj(a, "ACTION");
}

static void cmd_run(unsigned idx) {
    ActionObj* a;
    if (idx >= g_count) { printf("no object #%u\n", idx); return; }          // 번호 검사는 있다
    a = (ActionObj*)g_objs[idx];            // 버그: 이 객체가 정말 ActionObj 인지 확인하지 않는다
#ifdef PATCHED
    if (a->type != T_ACTION) { printf("object #%u is not an action (type=%u), skipped\n", idx, a->type); return; }
#endif
    printf("run #%u\n", idx);
    a->fn(a->arg);                          // TextObj 였다면 fn 과 arg 는 글자들이다
}

static void cmd_print(unsigned idx) {
    TextObj* t;
    unsigned n;
    if (idx >= g_count) { printf("no object #%u\n", idx); return; }
    t = (TextObj*)g_objs[idx];              // 버그: 이 객체가 정말 TextObj 인지 확인하지 않는다
#ifdef PATCHED
    if (t->type != T_TEXT) { printf("object #%u is not a text (type=%u), skipped\n", idx, t->type); return; }
#endif
    n = t->len;
    if (n > sizeof t->text) n = sizeof t->text;
    printf("text #%u: ", idx);
    fwrite(t->text, 1, n, stdout);          // ActionObj 였다면 name 뒷부분, fn, arg 가 그대로 나간다
    printf("\n");
}

static void load(const char* path) {
    unsigned char head[4], rec[2], body[256];
    FILE* f = fopen(path, "rb");
    if (!f) { printf("cannot open %s\n", path); return; }
    if (fread(head, 1, 4, f) != 4 || memcmp(head, "TCL1", 4) != 0) { printf("not a TCL1 file\n"); fclose(f); return; }

    while (fread(rec, 1, 2, f) == 2) {
        unsigned n = rec[1];
        if (fread(body, 1, n, f) != n) { printf("truncated record\n"); break; }
        switch (rec[0]) {
        case 'T': new_text(body, n); break;
        case 'A': new_action(body, n); break;
        case 'R': if (n == 1) cmd_run(body[0]); break;
        case 'P': if (n == 1) cmd_print(body[0]); break;
        default:  printf("unknown record %02X\n", rec[0]);
        }
    }
    fclose(f);
    printf("done\n");
}

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);       // 죽기 직전의 출력도 보이게
    _setmode(_fileno(stdout), _O_BINARY);   // 'P' 가 내보내는 바이트를 바꾸지 않게

    // 실행은 안 되지만 run_tool 을 바이너리에 남기기 위한 코드
    if (argc > 99) run_tool("notepad");

    load(argc > 1 ? argv[1] : "payload.bin");
    return 0;
}
