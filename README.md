# Type Confusion 실습 (x86 Windows, x32dbg)

### ▶ 실습설명서 바로 열기: https://jimproking.github.io/type-confusion-lab/

<sub>브라우저에서 바로 따라 할 수 있는 인터랙티브 설명서다. 단계별 체크와 기록표가 저장된다.</sub>

> 보안 공부 기록 #2 — 오버플로우가 하나도 없는데 EIP 가 넘어간다.

패치 디핑 리포트를 읽다 보면 "type confusion" 이라는 말이 계속 나오는데, 패치는 늘 `cmp` 한 줄이었다.
그 한 줄이 없으면 정확히 무슨 일이 벌어지는지 직접 보고 싶어서, 가장 작은 형태의 취약 프로그램을 만들어 x32dbg 로 따라가는 자료로 정리했다.
"글" 객체를 "동작" 객체로 읽게 만들어, 내가 쓴 글자가 함수 주소와 인자가 되게 하고 계산기를 띄운다.

> 교육용이다. 직접 빌드한 `type_lab.exe` 를 대상으로 한다.

**바로 시작:** [실습설명서 사이트](https://jimproking.github.io/type-confusion-lab/) (체크·기록표가 되는 버전) · [`실습설명서.md`](실습설명서.md) (GitHub 에서 바로 읽기) · [영상으로 보기 (YouTube)](https://www.youtube.com/watch?v=AUedIVZ2S4U)

[![Type confusion 실습 영상](https://img.youtube.com/vi/AUedIVZ2S4U/hqdefault.jpg)](https://www.youtube.com/watch?v=AUedIVZ2S4U)

앞 실습: [seh-overflow-lab](https://github.com/JimProKing/seh-overflow-lab). 같은 방식(설명서 + `lab.py` + 정답지 `trace`)으로 되어 있다.

## 이 실습으로 확인한 것

- 길이 검사·번호 검사가 **전부 맞아도** 실행 흐름이 넘어갈 수 있다는 것. 빠진 것은 종류 확인 한 줄
- C 의 캐스트는 검사가 아니라 "이 설계도로 읽겠다"는 선언일 뿐이라는 것
- 같은 버그가 방향에 따라 **실행 흐름 장악**(글 → 동작)도 되고 **정보 누출**(동작 → 글)도 된다는 것
- 누출 한 번으로 ASLR 이 풀리는 과정 (함수 사이의 간격은 그대로다)
- 셸코드가 없으니 DEP·GS 는 켜 둔 채로도 막지 못한다는 것
- 패치가 어셈블리에서 어떤 모양인지: `cmp dword ptr [ecx], 2` + 분기 하나

## SEH 오버플로우 실습과 비교

| | SEH 오버플로우 | Type confusion |
| --- | --- | --- |
| 망가뜨리는 것 | 버퍼 밖의 SEH 레코드 | 없음 (객체 안에만 쓴다) |
| 빠진 검사 | 길이 | 종류(`type`) |
| EIP 를 가져오는 순간 | 예외 → Handler 호출 | 평범한 함수 포인터 호출 |
| 셸코드 | 스택에 올린다 | 없음. 프로그램에 원래 있는 함수를 부른다 |
| 꺼야 하는 것 | GS, SafeSEH, SEHOP, DEP, ASLR | ASLR 하나 (보너스 공정에서는 그것도 켠다) |
| 프로그램의 끝 | 죽거나 강제 종료 | 정상 종료 (`done`) |

## 구성

| 파일 | 용도 |
| --- | --- |
| `실습설명서.md` | 단계별 설명서. GitHub 에서 바로 읽는다 |
| `실습설명서.html` | 같은 내용의 인터랙티브 버전. [사이트](https://jimproking.github.io/type-confusion-lab/)로 배포된다. 체크 표시와 기록표는 브라우저에 저장된다 |
| `.github/workflows/pages.yml` | main 에 푸시하면 `실습설명서.html` 을 GitHub Pages 로 배포하는 GitHub Actions |
| `type_lab.c` | 취약 프로그램 소스 (작은 문서 뷰어) |
| `build.bat` | 빌드 스크립트. exe 세 개를 만든다 |
| `lab.py` | 실습 도우미. payload.bin 생성, 위치 계산, 주소 검사, 패치 비교, 정답지(`trace`) |

`build.bat` 이 만드는 것:

| exe | 내용 | 쓰는 공정 |
| --- | --- | --- |
| `type_lab.exe` | 취약 버전, ASLR 끔 | 0 ~ 4 |
| `type_lab_fixed.exe` | 같은 소스를 `/DPATCHED` 로 빌드 (type 검사 추가) | 5 |
| `type_lab_aslr.exe` | 취약 버전, ASLR 켬 | 6 |

## 준비

1. Visual Studio(C++ 빌드 도구, x86), Python 3, x32dbg 를 설치한다.
2. `build.bat` 을 더블클릭한다. 점검 결과에 `[NG]` 가 없으면 된다.
3. [실습설명서 사이트](https://jimproking.github.io/type-confusion-lab/)(또는 `실습설명서.md`)를 열고 위에서 아래로 한 단계씩 따라간다.

설명서에 적힌 주소(`004010A0` 등)는 예시이며 빌드 환경에 따라 달라진다. 내 빌드의 정답은 `python lab.py check` 로 확인한다.

## 원리

프로그램은 파일을 읽어 두 종류의 객체를 만든다. 둘 다 48바이트이고, 종류는 첫 4바이트 `type` 으로만 구별된다.

```
위치   TextObj (글)             ActionObj (동작)
+0     type = 1                 type = 2
+4     len                      name[0..3]
+8     text[0..11]              name[4..15]
+20    text[12..15]             fn         <- 호출할 함수 주소
+24    text[16..39]             arg[0..23] <- 함수에 넘길 문자열
```

"객체 N 을 동작으로 실행" 명령을 처리하는 `cmd_run` 은 번호가 범위 안인지만 확인하고, 그 객체가 정말 ActionObj 인지는 확인하지 않는다.

```c
a = (ActionObj*)g_objs[idx];   // type 확인 없음
a->fn(a->arg);                 // 객체+20 을 호출, 객체+24 를 인자로
```

글 객체의 번호를 넘기면 글자 12~15 가 `fn`, 16~ 이 `arg` 로 읽힌다. 최종 입력의 글 내용:

```
[A * 12][run_tool 주소][c a l c 00]
          fn 칸          arg 칸
```

버퍼를 넘치게 쓰는 곳은 없다. 길이 검사와 번호 검사는 모두 있다. 셸코드도 없어서 DEP 는 켜 둔 채로 한다.

## 실습 흐름

| 공정 | 하는 일 | 명령 | 확인할 것 |
| --- | --- | --- | --- |
| 0. 준비·점검 | 빌드, 정상 문서 실행 | `lab.py check` → `hello` | `[print] hi there` |
| 1. 크래시 재현 | 글 `'A'×40` 을 동작으로 실행 | `lab.py crash` | EIP = `41414141`, 객체 첫 4바이트 = `01 00 00 00` |
| 2. 위치 찾기 | 패턴으로 fn·arg 가 되는 글자 위치 계산 | `lab.py pattern` → `offset <EIP 값>` → `mark` | EIP = `42424242`, `[esp+4]` → `CCCC` |
| 3. 주소 찾기 | 파일로는 고를 수 없는 함수 `run_tool` | `lab.py set run <주소>` | "맞음" |
| 4. 최종 실행 | fn 칸에 주소, arg 칸에 `calc` | `lab.py exploit` | 계산기가 한 번 뜨고 프로그램은 정상 종료 |
| 5. 패치 비교 | 같은 파일을 고친 버전에 | `lab.py fixed` | `object #0 is not an action`, 어셈블리의 `cmp [ecx],2` |
| 6. 보너스: ASLR | 반대 방향 혼동으로 주소 누출 | `lab.py leak` → `exploit --aslr` | ASLR 켠 exe 에서도 계산기 |

## lab.py 명령

찾은 값은 같은 폴더의 `values.json` 에 저장된다.

| 명령 | 하는 일 |
| --- | --- |
| `python lab.py check` | 빌드 점검 + 함수 주소 정답 + 구조체 배치 |
| `python lab.py hello` | 정상 문서 |
| `python lab.py crash` | 글 `'A'×40` + "객체 0 을 동작으로 실행" |
| `python lab.py pattern` | 글 = 겹치지 않는 패턴 40바이트 |
| `python lab.py offset <값>` | 죽었을 때의 EIP 값으로 글자 위치 계산 |
| `python lab.py mark` | `A*OFFSET + BBBB + C...` (위치 검증) |
| `python lab.py set run <주소>` | run_tool 주소 저장 |
| `python lab.py exploit [명령]` | 최종 입력 (기본 `calc`) |
| `python lab.py fixed` | 같은 payload.bin 을 취약/패치 버전에 넣어 비교 |
| `python lab.py leak` | ACTION 을 글로 출력시켜 함수 주소 읽기 |
| `python lab.py exploit --aslr` | 누출한 주소로 `type_lab_aslr.exe` 용 입력 |
| `python lab.py dump` | payload.bin 을 레코드 단위로 풀어서 보기 |
| `python lab.py show` / `reset` | 저장된 값 보기 / 지우기 |
| `python lab.py trace` | 정답지. 디버거 없이 혼동된 호출 장면을 보여준다 |

막히면 어느 공정에서든 `python lab.py trace` 를 실행해 내 화면과 비교한다.

## 파일 형식

```
"TCL1" + 레코드들          레코드 = [종류 1바이트][길이 1바이트][내용]

'T' (54)  내용 = 글자들 (최대 40)            -> TextObj 생성
'A' (41)  내용 = [동작 번호][인자 문자열]    -> ActionObj 생성 (0 = print, 1 = upper)
'R' (52)  내용 = [객체 번호]                 -> 그 객체를 동작으로 실행   (type 확인 없음)
'P' (50)  내용 = [객체 번호]                 -> 그 객체를 글로 출력       (type 확인 없음)
```

객체 번호는 만들어진 순서(0부터)다.

## 보호기법

| 보호기법 | 이 실습에서 | 이유 |
| --- | --- | --- |
| ASLR | 공정 0~4 는 끔(`/DYNAMICBASE:NO`), 공정 6 은 켬 | 함수 주소를 알아야 한다. 공정 6 에서는 누출로 알아낸다 |
| DEP | 켜 둠 | 셸코드를 쓰지 않고 프로그램에 원래 있는 함수를 호출한다 |
| GS (스택 쿠키) | 켜 둠 | 스택을 덮어쓰지 않는다 |
| SafeSEH / SEHOP | 상관없음 | 예외를 쓰지 않는다 |

Windows 설정(Exploit Protection)은 건드리지 않는다.

## 다음에 볼 것

- C++ 가상 함수 테이블(vtable)을 통한 혼동: `static_cast` 로 잘못 내려받은 객체의 가상 함수 호출
- 힙 배치를 맞춰야 하는 경우: 혼동된 필드가 객체 **밖**을 가리킬 때
- CFG(Control Flow Guard)가 켜져 있을 때 무엇이 막히고 무엇이 안 막히는지 (함수의 첫 줄로 가는 호출은 통과한다)
- 실제 문서 파서의 패치 전후 비교에서 "새로 생긴 `cmp`" 찾기

## 참고

- 실제 type confusion 은 C++ 의 잘못된 `static_cast`, 스크립트 엔진의 값 종류 착각, 파일 파서가 레코드 종류를 믿는 경우 등에서 생긴다. 모양은 같다: 같은 메모리를 다른 설계도로 읽는다.
- 패치는 대개 "쓰기 직전에 종류 확인" 한 줄이다. 공정 5 에서 어셈블리의 `cmp` + 분기로 확인한다.
