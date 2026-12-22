# website-security

[English](README.md)

Yapay zekâ kod asistanınıza bir siteyi saldırgan gözüyle kontrol ettiren, bulduğu açığı düzelttiren ve her madde için kanıt isteyen bir skill. Web siteleri, e-ticaret siteleri, yönetim panelleri ve API'ler için; hangi altyapıyı kullandığınız fark etmez.

Gerçek siteleri kurarken ve güvenliğini sıkılaştırırken ortaya çıktı. Tek kuralı var: **kanıt yoksa geçer not da yok.**

## Neleri kontrol eder

- **14 yaygın saldırı:** panele doğrudan girmek, ID değiştirmek, açıkta kalan API anahtarı, fiyatla oynamak, stoksuz ürün siparişi, sahte ödeme, kupon tekrarı, kendini admin yapmak, kod tahmini, yapay zekâyı kandırmak, XSS, sahte dosya yüklemek, açıkta kalan `.env`, SQL enjeksiyonu
- **Alışılmış listelerde olmayan kötüye kullanımlar:** sıfıra yuvarlanan fiyat, çift sipariş, "başarılı" görünüp kaybolan sipariş, stok kilitleme, Excel formülleri, sahte IP ile aşılan hız sınırı
- **Sunucu ve barındırma:** güvenlik başlıkları, nginx, SSH, güvenlik duvarı, Docker, systemd, statik barındırma
- **Kapsamlı sızma testi (izinli):** kapsam, keşif, teknoloji ve CVE tespiti, TLS, oturum ve JWT, yetkilendirme, enjeksiyon türleri, API ve GraphQL, SSRF, tedarik zinciri; şiddet dereceleri ve bulgu formatıyla
- **Yayına çıkış:** yedek, denetim kaydı, kişisel veri (KVKK/GDPR), e-posta alan adı ve yalnız site sahibinin yapabileceği işler

## Kurulum

**Claude Code**, eklenti olarak:

```
/plugin marketplace add ahmetutkukoc-sys/website-security
/plugin install website-security@website-security
```

**Claude Code**, elle: `skills/website-security` klasörünü `~/.claude/skills/` içine kopyalayın.

[Agent Skills](https://agentskills.io) biçimini destekleyen **diğer asistanlar:** aynı klasörü o asistanın skill klasörüne kopyalayın.

## Kullanım

İstediğiniz dilde yazın; rapor da o dilde gelir:

> Yayına almadan önce bu projede güvenlik kontrolü yap.

> Test sunucumuzda izinli sızma testi yap ve raporunu yaz.

> Kupon ve kartla ödeme ekliyoruz. Neler güvenli olmalı?

Giriş, ödeme ya da dosya yükleme gibi bir özellik eklerken skill kendiliğinden de devreye girer.

## Betikleri tek başına kullanmak

Node.js 18.15 ve üstü yeterli. Adını verdiğiniz siteye giden GET istekleri dışında hiçbir yere veri gönderilmez.

```bash
cd skills/website-security
node scripts/scan-secrets.mjs ../sitem/dist       # kodda ve derlemede sır, git geçmişinde .env
node scripts/check-site.mjs https://example.com   # başlıklar, çerezler, açıkta dosyalar, betiklerde anahtar
```

Çıkış kodları: `0` temiz, `1` sorun var, `2` çalıştırılamadı. Bulunan sırlar her zaman maskelenir.

## Sınırları

- Yalnız size ait ya da test izniniz olan siteleri kontrol edin.
- Temiz sonuç, sitenin güvenli olduğunu kanıtlamaz. Gerçek satış yapan mağazalar ayrıca bağımsız sızma testi yaptırmalıdır.
- Kişisel veri maddeleri teknik hatırlatmadır, hukuki görüş değildir.

## Katkı

Hata bildirimi ve pull request'lere açıktır; en çok da bu listeyi aşmış saldırılar işe yarar. Etkilenen sitenin adını vermeden anlatın. Betik değiştirirseniz `npm test` çalıştırın.

## Lisans

[MIT](LICENSE)
