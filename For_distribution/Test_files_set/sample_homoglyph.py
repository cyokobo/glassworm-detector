# テストファイル 3: 同形異字 (Homoglyph Attack)
# キリル文字がラテン文字に偽装されている

def lоgin(usеrname, pаssword):
    # ↑ lоgin の "о" は U+043E (キリル文字 O)
    # ↑ usеrname の "е" は U+0435 (キリル文字 е)
    # ↑ pаssword の "а" は U+0430 (キリル文字 а)
    print("ログイン処理")

clаss Authеnticator:
    # ↑ clаss の "а" = キリル、Authеnticator の "е" = キリル
    def vеrify(self):
        pass
