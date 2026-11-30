/*
  학습용 예시 룰 모음.
  요청 항목(뮤텍스/패킹/MZ-PE/Sleep/인코딩)을 YARA 로 표현한 예시.
  각 룰이 하나의 개념을 가르치도록 작게 나눠 두었다.
*/

import "pe"


rule PE_Executable
{
    meta:
        description = "MZ + PE 헤더로 Windows 실행파일(PE) 식별"
        concept = "mz, pe"
    condition:
        // 0x5A4D = 'MZ' (파일 맨 앞 2바이트)
        uint16(0) == 0x5A4D and
        // e_lfanew(0x3C)가 가리키는 곳의 4바이트가 'PE\0\0'(0x00004550)
        uint32(uint32(0x3C)) == 0x00004550
}


rule AntiReexec_CreateMutex
{
    meta:
        description = "CreateMutex - 뮤텍스로 악성코드 중복 실행 방지"
        concept = "CreateMutexA"
    strings:
        $a = "CreateMutexA" ascii
        $b = "CreateMutexW" ascii
    condition:
        uint16(0) == 0x5A4D and
        // 임포트 테이블로 보는 게 더 정확(문자열 난독화 대비해 둘 다 확인)
        (pe.imports("kernel32.dll", "CreateMutexA") or any of them)
}


rule Evasion_Sleep_Delay
{
    meta:
        description = "Sleep 계열 - 시간 지연을 통한 샌드박스/분석 회피"
        concept = "Sleep"
    condition:
        uint16(0) == 0x5A4D and
        (
            pe.imports("kernel32.dll", "Sleep") or
            pe.imports("kernel32.dll", "SleepEx") or
            pe.imports("ntdll.dll", "NtDelayExecution")
        )
}


rule Packer_UPX_FSG
{
    meta:
        description = "UPX / FSG 패커 흔적(섹션명 마커)"
        concept = "upx, fsg 패킹"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx  = "UPX!" ascii
        $fsg  = "FSG!" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
        // 참고: pe 모듈로 섹션명을 직접 봐도 된다:
        //   for any s in pe.sections : ( s.name == "UPX0" )
}


rule Encoding_Base64_Blob
{
    meta:
        description = "base64 인코딩 문자열 탐지(패딩 '='로 끝나는 형태) - 정규식"
        concept = "base64, 끝이 = 인 것"
    strings:
        // base64 알파벳([A-Za-z0-9+/]) 16자 이상 + 끝에 패딩 '=' 1~2개
        // '/'는 정규식 구분자라 \/ 로 이스케이프
        $b64 = /[A-Za-z0-9+\/]{16,}={1,2}/
    condition:
        $b64
        // 주의: 정상 파일에도 base64가 흔하므로 단독 매칭은 노이즈가 있다.
        // 실전에선 uint16(0)==0x5A4D 등으로 범위를 좁히거나 다른 지표와 결합.
}


rule Encoding_XOR_HttpString
{
    meta:
        description = "XOR 인코딩된 'http://' 문자열 탐지 - xor 수식어"
        concept = "xor 인코딩"
    strings:
        // xor(0x01-0xff): 1~255 모든 단일바이트 키로 XOR한 형태를 탐지
        // (0x00 제외 → 평문은 제외하고 '실제로 인코딩된' 것만)
        $x = "http://" xor(0x01-0xff)
    condition:
        $x
}
