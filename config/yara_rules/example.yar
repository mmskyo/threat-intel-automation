/*
  예시 YARA 룰. Phase 1에서 static_analysis/yara_scan.py 가 이 폴더의 룰을 로드합니다.
  실제 탐지 룰은 https://github.com/Yara-Rules/rules 등을 참고해 추가하세요.
*/

rule Suspicious_Strings_Generic
{
    meta:
        description = "흔한 의심 문자열 (데모용, 오탐 많음)"
        author = "you"
    strings:
        $a = "cmd.exe" nocase
        $b = "powershell" nocase
        $c = "CreateRemoteThread"
        $d = "VirtualAllocEx"
    condition:
        2 of them
}

rule EICAR_Test_File
{
    meta:
        description = "EICAR 표준 테스트 파일 탐지 (파이프라인 검증용)"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}
