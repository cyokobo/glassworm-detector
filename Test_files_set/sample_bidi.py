# テストファイル 1: 双方向制御文字 (Trojan Source の典型例)
# 参考: CVE-2021-42574

def check_access(user_role):
    # 一見 "user" を返すように見えるが、U+202E により表示が反転している
    access_level = "user‮ ADMIN"
    return access_level

def validate_input(data):
    # U+202A (LEFT-TO-RIGHT EMBEDDING) が混入
    result = "safe‪_value"
    return result
