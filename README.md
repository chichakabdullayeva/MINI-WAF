# mini-waf

C dilində yazılmış kiçik bir Web Application Firewall (WAF) və reverse proxy.
Node.js backend-in qarşısında dayanır, gələn HTTP sorğularına baxır, şübhəli olanı
backend-ə buraxmır, təmiz olanı isə olduğu kimi ötürüb cavabı geri qaytarır.

Bunu Holberton School-da C dilində öyrəndiklərimi (göstəricilər, dinamik yaddaş,
fayllarla və socket-lərlə işləmək, Makefile, valgrind ilə yaddaş yoxlaması) bir
yerə yığıb real bir şeydə tətbiq etmək üçün yazdım. Məqsəd həm C-ni daha yaxşı
başa düşmək, həm də veb təhlükəsizliyinin (SQL injection, XSS, path traversal,
DDoS) aşağı səviyyədə necə işlədiyini görmək idi. İstehsalat üçün hazır məhsul
deyil, öyrənmək üçün layihədir, aşağıda məhdudiyyətləri də yazmışam.

## Necə işləyir

Proqram 8080 portunu dinləyir (dəyişmək olar). Brauzer və ya hücumçu birbaşa ona
qoşulur, Node.js backend isə 127.0.0.1:5000-də arxada qalır. Sorğu gələndə bu
ardıcıllıqla gedir:

1. Bağlantı qəbul edilir və IP ünvanı yadda saxlanır.
2. Başlıqlar tam gələn kimi IP-nin rate limit vəziyyətinə baxılır. Limit keçilibsə 429 qaytarılır.
3. Sorğu sətri və başlıqlar parçalanır. Format pozuqdursa (400), URI çox uzundursa (414),
   başlıqlar çox böyükdürsə (431) rədd edilir.
4. Metod yoxlanır (TRACE, TRACK, CONNECT və tanınmayanlar 405 ilə qayıdır), Content-Length
   limitdən böyükdürsə 413, `Transfer-Encoding: chunked` gəlibsə 411 qaytarılır.
5. Body tam gəldikdən sonra URI, başlıqlar və body URL decode olunur (lazım olsa 3 dəfəyə
   qədər, çünki hücumçular `%252e` kimi ikiqat kodlama işlədir) və `rules/signatures.conf`
   faylındakı regex qaydaları ilə yoxlanır.
6. Hücum tapılsa backend-ə heç nə göndərilmir, müştəriyə `403 Forbidden` qayıdır və
   `waf_alerts.log` faylına sətir yazılır.
7. Hər şey təmizdirsə sorğu backend-ə ötürülür, cavab müştəriyə axıdılır.

Backend-ə gedən sorğuda `Connection: close` olur və `X-Forwarded-For` başlığına müştərinin
real IP-si yazılır. Müştərinin özünün göndərdiyi `X-Forwarded-For` və `X-Real-IP` atılır ki,
IP saxtalaşdırıla bilməsin.

## İstifadə olunan texnologiyalar

C (gnu99). Bütün kod C-dədir, kənar kitabxana yoxdur, yalnız libc və POSIX.

POSIX socket API-si: `socket`, `bind`, `listen`, `accept4`, `connect`, `recv`, `send`,
`setsockopt` (`SO_REUSEADDR`, `TCP_NODELAY`). Hər şey TCP üzərində əl ilə yazılıb.

epoll (Linux). Bütün socket-lər `O_NONBLOCK` rejimindədir və `epoll_create1`, `epoll_ctl`,
`epoll_wait` ilə tək bir thread min-lərlə bağlantını idarə edir. Hər bağlantının
vəziyyəti var (sorğunu oxuyur, backend-ə qoşulur, cavab ötürür və s.). Müştəri yavaş
oxuyanda backend-dən oxumağı müvəqqəti dayandırıram ki, yaddaş şişməsin.

`<regex.h>`. İmzalar POSIX genişlədilmiş regex-dir, `regcomp` ilə proqram başlayanda bir dəfə
tərtib olunur, hər sorğuda `regexec` işləyir.

Öz yazdığım HTTP parser. Sorğu sətrini, başlıqları və Content-Length-i əllə parçalayır,
şübhəli formatları (tək `\n`, NUL bayt, təkrarlanan Content-Length) rədd edir.

Rate limit. Hər IP üçün son N sorğunun vaxtı dairəvi massivdə saxlanır, hash cədvəlində
(zəncirvari siyahı) axtarılır. Pəncərədə limit aşılsa IP bir müddət bloklanır.

pthread. Yalnız bir məqsəd üçün: `-a` seçimi ilə bloklanan hücumlar backend-in
`POST /internal/waf-alert` endpoint-inə göndərilir. Bunu ayrı thread edir ki, backend yavaş
cavab verəndə WAF-ın əsas dövrü gözləməsin.

gcc `-Wall -Wextra -Werror -pedantic` ilə tərtib olunur, valgrind ilə yaddaş sızması
yoxlanıb. Test üçün bash, curl, python3 və Node.js (test backend-i üçün) istifadə edilib.

## Quraşdırma

Lazım olan: gcc, make, Linux (epoll olduğu üçün). Testlər üçün əlavə olaraq node, curl, python3.

    make
    ./mini_waf

Default olaraq 8080-i dinləyir, 127.0.0.1:5000-ə ötürür. Backend-i başqa terminalda qaldır,
sonra brauzerdə `http://localhost:8080` aç.

Seçimlər:

    -l PORT     dinlənən port (8080)
    -b PORT     backend portu (5000)
    -H HOST     backend ünvanı (127.0.0.1)
    -s FAYL     imza faylı (rules/signatures.conf)
    -o FAYL     log faylı (waf_alerts.log)
    -r SAY      pəncərədə icazə verilən sorğu sayı, 0 = rate limit söndürülür (20)
    -w SANİYƏ   rate limit pəncərəsi (10)
    -t SANİYƏ   limit keçən IP-nin bloklanma müddəti (60)
    -m BAYT     maksimum Content-Length (1048576)
    -i SANİYƏ   boş qalan bağlantının timeout-u (15)
    -c SAY      eyni anda maksimum bağlantı (4096)
    -a          bloklananları backend-ə də göndər
    -h          kömək

Məsələn: `./mini_waf -l 8080 -b 5000 -r 50 -w 10 -a`

Proqramı Ctrl+C ilə dayandırmaq olar. Açıq bağlantıları və yaddaşı təmizləyib çıxır.

## Qaydalar

Hücum imzaları koddan ayrı, `rules/signatures.conf` faylındadır. Hər sətir
`KATEQORİYA => regex` formatındadır:

    SQLi => \bunion\b.{0,100}\bselect\b
    XSS => <[[:space:]]*script
    PathTraversal => \.\./

Kateqoriya adı log-da və cavabda `[BLOCKED - SQLi]` kimi görünür. Yeni qayda əlavə etmək üçün
sətir yaz və proqramı yenidən başlat, kodu dəyişmək lazım deyil. Regex səhv yazılıbsa proqram
hansı sətirdə problem olduğunu deyib başlamır.

Başlanğıc qaydalar SQL injection, XSS və path traversal üçündür. Tapşırıqdakı sadə `--`
qaydasını dəyişdim, çünki tək başına `--` adi mətnlərdə də çıxır (məsələn şikayət mətnində
və ya `--verbose` kimi parametrlərdə) və təmiz sorğuları bloklayırdı. Əvəzinə `'` işarəsindən
sonra gələn `--`, `#` və `/*` yoxlanır. Eyni səbəblə `or 1=1` tipli qaydada yalnız `x=y`
şəklində müqayisə axtarılır.

## Log

Bloklanan hər sorğu `waf_alerts.log` faylına belə yazılır:

    [2026-11-29 13:08:36] [BLOCKED - XSS] ip=127.0.0.1 method=POST uri="/api/complaints" where=body payload="<script"

`where` hücumun harada tapıldığını (uri, headers, body), `payload` isə qaydaya uyğun gələn
hissəni göstərir. Payload-dakı yeni sətir və qeyri-adi simvollar `\x0a` kimi yazılır ki,
kimsə log-a saxta sətir salmasın. Rate limit üçün yalnız IP-nin bloklandığı an bir sətir yazılır,
yoxsa hücum zamanı fayl dolardı.

Backend-ə alert göndərmək üçün (`-a`) backend-də belə bir endpoint olmalıdır. Express üçün nümunə:

    app.post('/internal/waf-alert', express.json(), (req, res) => {
      // req.body: { time, ip, type, method, uri, where, payload }
      console.log('WAF:', req.body);
      res.json({ ok: true });
    });

`/internal/` ilə başlayan yollar WAF tərəfindən xaricdən gələn sorğular üçün həmişə bloklanır
(böyük-kiçik hərf və URL kodlaması da nəzərə alınır), ona görə bu endpoint-ə yalnız WAF-ın
özü yaza bilir. Bir şərtlə ki, backend yalnız `127.0.0.1`-də dinləsin. Əks halda kimsə
5000 portuna birbaşa qoşulub WAF-ı yan keçə bilər.

## Test

    make test          # bütün yoxlamalar
    make valgrind      # eyni testlər valgrind altında

`tests/run_tests.sh` test backend-i (`test-backend/server.js`) və WAF-ı qaldırır, sonra curl ilə
80-dən çox sorğu göndərib cavab kodlarını yoxlayır: normal sorğular, hər kateqoriyadan hücumlar,
kodlama ilə gizlətmə cəhdləri, böyük cavabların bütöv gəlməsi, paralel yük, rate limit, ölü
backend və log faylının formatı. `tests/raw_tests.py` curl-un göndərə bilmədiyi şeyləri
(pozuq sorğular, yarımçıq göndərilən sorğular, 600 boş bağlantı, yavaş oxuyan müştəri) xam socket
ilə yoxlayır.

Test backend-i əsl Grumble backend-i deyil, sadəcə WAF-ı yoxlamaq üçün yazılmış kiçik bir
serverdir. Əsl layihədə `-b` ilə öz backend portunu göstərmək kifayətdir.

## Qovluqlar

    include/    header faylları
    src/main.c          başlanğıc, seçimlər, siqnallar
    src/server.c        epoll dövrü, bağlantıların vəziyyəti
    src/proxy.c         backend-ə qoşulma, sorğunun yenidən yığılması
    src/http_parser.c   HTTP parser və url_decode
    src/waf.c           imza yoxlaması, rate limit, metod və ölçü qaydaları
    src/logger.c        log faylı və backend-ə alert
    rules/signatures.conf   hücum imzaları
    test-backend/       test üçün Node serveri
    tests/              test skriptləri

## Məhdudiyyətlər

Bunlar bilərəkdən sadə saxlanıb və ya vaxtım çatmayıb:

Yalnız Linux (epoll) və yalnız IPv4. HTTPS yoxdur, TLS üçün WAF-ın qarşısına nginx kimi bir şey
qoymaq lazımdır. Hər sorğu üçün yeni bağlantı açılır, HTTP keep-alive dəstəklənmir.
`Transfer-Encoding: chunked` sorğuları rədd edilir (411), çünki body-nin tam ölçüsünü bilmədən
yoxlamaq olmur. Bu səbəbdən `Upgrade` başlığı da atılır, yəni WebSocket WAF-dan keçmir.

Regex əsaslı yoxlama mükəmməl deyil. Yeni və ya qəribə üsullarla yazılmış hücumlar keçə bilər,
nadir hallarda isə təmiz mətn səhvən bloklana bilər. Bu tipli WAF-lar ehtiyat qatıdır,
backend-də parametrli SQL sorğuları və çıxış kodlaması əvəz olunmur.

Rate limit IP-yə görə işləyir. Əgər çoxlu istifadəçi eyni NAT və ya başqa proxy arxasındadırsa,
hamısı bir IP kimi görünür. Çox böyük DDoS-u (şəbəkə səviyyəsində) bir C proqramı dayandıra bilməz,
yalnız tətbiq səviyyəsində sadə hücumları yavaşladır.
