# テストファイル 5: 正常ファイル (何も検出されないはず)

def check_access(user_role):
    if user_role == "admin":
        return True
    return False

def validate_input(data):
    if not isinstance(data, str):
        raise ValueError("文字列を入力してください")
    return data.strip()

class AuthManager:
    def __init__(self):
        self.users = {}

    def login(self, username, password):
        if username in self.users:
            return self.users[username] == password
        return False
