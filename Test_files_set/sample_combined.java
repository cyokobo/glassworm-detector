// テストファイル 4: 複合攻撃パターン
// 双方向制御 + ゼロ幅 + 同形異字 を同時に含む

public class Sеcurity​Manager {
    // "е" = キリル (U+0435), "​" = U+200B

    private static boolean isАdmin(String role) {
        // "А" = キリル大文字 A (U+0410)
        String check = "user‮ ADMIN‬";
        // ↑ U+202E と U+202C が混入
        return role.equals(check);
    }

    public void аuthenticate(String usеr) {
        // "а" = キリル (U+0430), "е" = キリル (U+0435)
        if (isАdmin(usеr)) {
            grantАccess();
        }
    }
}
