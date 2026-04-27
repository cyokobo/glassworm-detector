// テストファイル 2: ゼロ幅文字 (Zero Width Characters)

function validateUser​Input(data) {
    // ↑ 関数名に U+200B (ZERO WIDTH SPACE) が混入
    // 見た目は validateUserInput だが実際は別の識別子
    return data;
}

const pass​word = "secret";
// ↑ U+200B が "pass" と "word" の間に挿入されている

function isAdmin​Check() {
    // U+200C (ZERO WIDTH NON-JOINER) が混入
    return false;
}
