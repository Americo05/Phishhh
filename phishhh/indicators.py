CLOUD_DOMAINS= [
    "amazonaws.com",
    "storage.googleapis.com",
    "firebasestorage.googleapis.com",
    "blob.core.windows.net",
    "r2.dev"
    ]

SEVERITY_ORDER = [
    "CRITICAL", "WARNING", "LOW", "INFO", "UNKNOWN", "OK"
    ]
SCHEME_SEVERITY = {
    # Normal web links
    "http": "OK",
    "https": "OK",

    # No scheme at all legitimate emails almost always have one
    "": "LOW",

    # Contact links lead the victim to write, call or message someone
    "mailto": "INFO",
    "tel": "INFO",
    "callto": "INFO",
    "sip": "INFO",
    "sms": "INFO",
    "whatsapp": "INFO",
    "tg": "INFO",
    "skype": "INFO",

    # Old or unusual protocols
    "ftp": "LOW",
    "magnet": "LOW",

    # Payments, common in scams and extortion
    "bitcoin": "WARNING",

    # Open documents directly in Office
    "ms-word": "WARNING",
    "ms-excel": "WARNING",
    "ms-powerpoint": "WARNING",

    # Install apps outside the official stores
    "itms-services": "WARNING",
    "intent": "WARNING",

    # Run code, embed content or reach local and network files
    "javascript": "CRITICAL",
    "vbscript": "CRITICAL",
    "data": "CRITICAL",
    "file": "CRITICAL",
    "ms-msdt": "CRITICAL",
    "search-ms": "CRITICAL",
}

# Attachment extensions that are risky in an email, by severity.
# Only the last extension counts ("invoice.pdf.exe" -> ".exe").
DANGEROUS_EXTENSIONS = {
    # Windows executables and installers: run code when opened
    ".exe": "CRITICAL",
    ".scr": "CRITICAL",
    ".com": "CRITICAL",
    ".pif": "CRITICAL",
    ".msi": "CRITICAL",
    ".dll": "CRITICAL",
    ".cpl": "CRITICAL",

    # Scripts: run code through a built-in Windows interpreter
    ".js": "CRITICAL",
    ".jse": "CRITICAL",
    ".vbs": "CRITICAL",
    ".vbe": "CRITICAL",
    ".wsf": "CRITICAL",
    ".ps1": "CRITICAL",
    ".bat": "CRITICAL",
    ".cmd": "CRITICAL",
    ".hta": "CRITICAL",

    # Shortcuts and Windows-specific files that can launch commands
    ".lnk": "CRITICAL",
    ".url": "WARNING",
    ".reg": "CRITICAL",
    ".chm": "CRITICAL",
    ".one": "WARNING",        # OneNote, abused to hide embedded scripts

    # Disk images: their content skips the "downloaded from the internet" warning
    ".iso": "CRITICAL",
    ".img": "CRITICAL",
    ".vhd": "CRITICAL",
    ".vhdx": "CRITICAL",

    # Java and Android packages
    ".jar": "CRITICAL",
    ".apk": "WARNING",

    # Web pages: often a fake login page that sends the password to the attacker
    ".html": "WARNING",
    ".htm": "WARNING",
    ".shtml": "WARNING",
    ".svg": "WARNING",        # an image format that can contain scripts

    # Office files with macros
    ".docm": "WARNING",
    ".xlsm": "WARNING",
    ".pptm": "WARNING",
    ".dotm": "WARNING",
    ".xlam": "WARNING",

    # Older Office formats, which can also carry macros
    ".doc": "LOW",
    ".xls": "LOW",
    ".ppt": "LOW",
    ".rtf": "LOW",

    # Archives: hide their content from filters and are often password-protected
    ".zip": "LOW",
    ".rar": "LOW",
    ".7z": "LOW",
    ".gz": "LOW",
    ".cab": "LOW",
    ".ace": "WARNING",
}

DECOY_EXTENSIONS = [
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png"
    ]

# URL shorteners: links that hide their real destination.
#
# Adapted from https://github.com/boutetnico/url-shorteners (list.txt),
# by boutetnico, released under the BSD license (see THIRD_PARTY_LICENSES.md).
# Changes: lowercased, removed duplicates, malformed entries and domains that
# are not shorteners, moved brand shorteners to their own list and added
# shorteners in common use today.

# General-purpose shorteners: anyone can create a link that goes anywhere (LOW)
SHORTENER_DOMAINS = [
    "0rz.tw", "1-url.net", "126.am", "1tk.us", "1un.fr", "1url.com",
    "1url.cz", "1wb2.net", "2.gp", "2.ht", "2ad.in", "2doc.net",
    "2fear.com", "2long.cc", "2tu.us", "2ty.in", "2u.xf.cz", "3ra.be",
    "3x.si", "4i.ae", "4view.me", "5em.cz", "5url.net", "5z8.info",
    "6fr.ru", "6g6.eu", "7.ly", "76.gd", "77.ai", "7fth.cc",
    "7li.in", "7vd.cn", "8u.cz", "944.la", "98.to", "a0.fr",
    "abbr.sk", "ad-med.cz", "ad5.eu", "ad7.biz", "adb.ug", "adf.ly",
    "adfa.st", "adfly.fr", "adli.pw", "adv.li", "ajn.me", "aka.gr",
    "alil.in", "any.gs", "aqva.pl", "ares.tl", "asso.in", "au.ms",
    "ayt.fr", "azali.fr", "b00.fr", "b23.ru", "b54.in", "baid.us",
    "bc.vc", "bee4.biz", "bim.im", "bit.do", "bit.ly", "bitly.com",
    "bitw.in", "bl.ink", "blap.net", "ble.pl", "boi.re", "bote.me",
    "bougn.at", "br4.in", "brk.to", "brzu.net", "bul.lu", "bxl.me",
    "bzh.me", "cachor.ro", "captur.in", "cbug.cc", "cc.cc", "ccj.im",
    "cf.ly", "cf2.me", "cf6.co", "clck.ru", "cli.gs", "clikk.in",
    "cn86.org", "couic.fr", "cr.tl", "cudder.it", "cur.lv", "curl.im",
    "cut.pe", "cut.sk", "cutt.eu", "cutt.ly", "cutt.us", "cutu.me",
    "cybr.fr", "cyonix.to", "d75.eu", "daa.pl", "dd.ma", "ddp.net",
    "dft.ba", "doiop.com", "dolp.cc", "dopice.sk", "droid.ws", "dv.gd",
    "dyo.gs", "e37.eu", "ecra.se", "ely.re", "erax.cz", "erw.cz",
    "ex9.co", "ezurl.cc", "fff.re", "fff.to", "fff.wf", "filz.fr",
    "fnk.es", "foe.hn", "folu.me", "freze.it", "fur.ly", "g00.me",
    "gg.gg", "goo-gl.me", "goo.gl", "goo.lu", "grem.io", "guiama.is",
    "hadej.co", "hide.my", "hill.cm", "hjkl.fr", "hops.me", "href.li",
    "ht.ly", "i-2.co", "i99.cz", "icit.fr", "ick.li", "icks.ro",
    "iiiii.in", "iky.fr", "ilix.in", "info.ms", "is.gd", "isra.li",
    "itm.im", "ity.im", "ix.sk", "j.gs", "j.mp", "jdem.cz",
    "jieb.be", "jp22.net", "jqw.de", "kask.us", "kfd.pl", "korta.nu",
    "kr3w.de", "krat.si", "kratsi.cz", "krod.cz", "kuc.cz", "kxb.me",
    "l-k.be", "l.ead.me", "l9.fr", "lc-s.co", "lc.cx", "lcut.in",
    "lick.my", "lien.li", "lien.pl", "lin.io", "linkn.co", "llu.ch",
    "lnk.co", "lnk.ly", "lnk.sk", "lnks.fr", "lnky.fr", "lnp.sn",
    "lp25.fr", "lvvk.com", "m1p.fr", "m3mi.com", "make.my", "mdl29.net",
    "mic.fr", "migre.me", "minu.me", "more.sh", "mut.lu", "myurl.in",
    "net.ms", "nicou.ch", "nig.gr", "nov.io", "nq.st", "nxy.in",
    "o-x.fr", "okok.fr", "ou.af", "ou.gd", "oua.be", "ow.ly",
    "p.pw", "parky.tv", "past.is", "pdh.co", "ph.ly", "pich.in",
    "pin.st", "plots.fr", "pm.wu.cz", "po.st", "ppfr.it", "ppst.me",
    "ppt.cc", "ppt.li", "prejit.cz", "ptab.it", "ptm.ro", "pw2.ro",
    "py6.ru", "q.gs", "qbn.ru", "qqc.co", "qr.net", "qrco.de",
    "qrtag.fr", "qxp.cz", "qxp.sk", "rb.gy", "rb6.co", "rcknr.io",
    "rdz.me", "rebrand.ly", "rebrandly.com", "redir.ec", "redir.fr", "redu.it",
    "ref.so", "reise.lc", "relink.fr", "ri.ms", "riz.cz", "rod.gs",
    "roflc.at", "rt.se", "s-url.fr", "s.ee", "s.id", "safe.mn",
    "sagyap.tk", "sdu.sk", "seeme.at", "segue.se", "sh.st", "shar.as",
    "short.cc", "short.ie", "short.io", "short.pk", "shorturl.at", "shorturl.gg",
    "shrt.in", "shy.si", "sicax.net", "sina.lt", "sk.gy", "skr.sk",
    "skroc.pl", "smll.co", "sn.im", "snip.ly", "snsw.us", "soo.gd",
    "spn.sr", "sq6.ru", "ssl.gs", "su.pr", "surl.li", "surl.me",
    "sux.cz", "sy.pe", "t.cn", "t.co", "t.ly", "t2m.io",
    "ta.gd", "tabzi.com", "tau.pe", "tdjt.cz", "tek.io", "thesa.us",
    "tin.li", "tini.cc", "tiny.cc", "tiny.lt", "tiny.ms", "tiny.one",
    "tiny.pl", "tinyurl.com", "tinyurl.hu", "tinyurl.ws", "tixsu.com", "tldr.sk",
    "tllg.net", "tnij.org", "tny.cz", "tny.im", "to.ly", "to8.cc",
    "tohle.de", "tpmr.com", "tr.im", "tr5.in", "trck.me", "trick.ly",
    "trkr.ws", "trunc.it", "twet.fr", "twi.im", "twlr.me", "twurl.nl",
    "u.nu", "u.to", "uby.es", "ucam.me", "ug.cz", "ulmt.in",
    "unlc.us", "upzat.com", "ur1.ca", "url2.fr", "url5.org", "urlin.it",
    "urls.fr", "urlz.fr", "urub.us", "utfg.sk", "v.gd", "v.ht",
    "v5.gd", "vaaa.fr", "valv.im", "vaza.me", "vbly.us", "vd55.com",
    "verd.in", "vgn.me", "vov.li", "vsll.eu", "vt802.us", "vur.me",
    "vv.vg", "w1p.fr", "waa.ai", "wb1.eu", "web99.eu", "wed.li",
    "wideo.fr", "wn.nr", "wtc.la", "wu.cz", "ww7.fr", "wwy.me",
    "x.co", "x.gd", "x.nu", "x10.mx", "x2c.eu", "xav.cc",
    "xgd.in", "xib.me", "xl8.eu", "xoe.cz", "xrl.us", "xt3.me",
    "xua.me", "xub.me", "xurls.co", "yagoa.fr", "yagoa.me", "yau.sh",
    "yeca.eu", "yect.com", "yep.it", "yogh.me", "yon.ir", "ysear.ch",
    "yyv.co", "z9.fr", "zapit.nu", "zeek.ir", "zkr.cz", "zkrat.me",
    "zkrt.cz", "zoodl.com", "zpag.es", "zsms.net", "zti.me", "zxq.net",
    "zyva.org", "zzb.bz",
]

# Brand shorteners: only redirect to the brand's own site, common in legitimate
# newsletters (INFO)
BRAND_SHORTENER_DOMAINS = [
    "abcn.ws", "amzn.to", "apne.ws", "buff.ly", "cbs.so",
    "cbsn.ws", "dai.ly", "dlvr.it", "fxn.ws", "lnkd.in",
    "mcaf.ee", "nbcnews.to", "nyti.ms", "reut.rs", "t.me",
    "trib.al", "wapo.st", "wp.me", "youtu.be",
]

VT_CRITICAL_DETECTIONS = 5