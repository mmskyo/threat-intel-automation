/*
  학습용 예시 룰 — 오탐(false positive) 감소 버전.

  핵심 전략:
   - 약한 단일 지표(뮤텍스/Sleep/base64)는 'private' 로 둬서 단독 보고 금지
     → 정상 프로그램도 흔히 쓰므로 혼자서는 탐지 신호가 못 됨
   - 'report' 룰은 (a) 강한 단일 신호(패킹/XOR URL) 또는
     (b) 약한 지표가 여럿 함께일 때만 매칭 → 노이즈 급감
   - loose 문자열 대신 pe 모듈로 임포트/섹션을 직접 확인
*/

import "pe"


/* ===== 비공개 지표(private): 단독으로는 보고하지 않음 ===== */

private rule ind_pe
{
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}

private rule ind_mutex
{
    // 임포트 테이블을 직접 확인(문자열 매칭보다 정확)
    condition:
        ind_pe and pe.imports("kernel32.dll", "CreateMutexA")
}

private rule ind_sleep
{
    condition:
        ind_pe and (
            pe.imports("kernel32.dll", "Sleep") or
            pe.imports("kernel32.dll", "SleepEx") or
            pe.imports("ntdll.dll", "NtDelayExecution")
        )
}

private rule ind_base64
{
    strings:
        // 길이 24자 이상 + 패딩 '='. 단건은 노이즈라 '3건 이상'일 때만 지표로 인정
        $b64 = /[A-Za-z0-9+\/]{24,}={1,2}/
    condition:
        ind_pe and #b64 >= 3
}


/* ===== 보고 규칙(report) ===== */

rule Packed_UPX_FSG
{
    meta:
        description = "UPX/FSG 패킹 흔적(섹션명). 단, 정상 SW도 UPX 쓸 수 있음"
        confidence = "medium"
    condition:
        // 섹션명 직접 확인 → 파일 아무데나 'UPX0' 문자열이 있어 생기는 오탐 제거
        ind_pe and
        for any s in pe.sections : (
            s.name == "UPX0" or s.name == "UPX1" or s.name == "FSG!"
        )
}

rule Encoding_XOR_URL
{
    meta:
        description = "XOR 인코딩된 URL(단일바이트 키). 정상 파일엔 매우 드문 강한 신호"
        confidence = "high"
    strings:
        $h = "http://"  xor(0x01-0xff)
        $s = "https://" xor(0x01-0xff)
    condition:
        any of them
}

rule Suspicious_PE_Combo
{
    meta:
        description = "약한 지표(뮤텍스+Sleep+base64다수)가 '모두' 함께일 때만 보고 → 오탐 감소"
        confidence = "medium"
    condition:
        // 하나하나는 정상에도 흔하지만, 셋이 동시에 겹치면 들여다볼 가치가 생김.
        // 임계값을 높일수록(=all) 오탐↓ 미탐↑ — 운영하며 조정하는 지점.
        ind_pe and ind_mutex and ind_sleep and ind_base64
}
