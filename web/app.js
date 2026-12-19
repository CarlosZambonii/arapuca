(function () {
  "use strict";

  var WORLD = "data/world-110m.json";
  var state = { data: null, world: null, unavailable: false };

  /* ---------- language ----------

     English is the source: it is what the HTML carries, so the page reads
     correctly before any script runs. Portuguese is a dictionary applied on
     top. The choice is remembered per visitor, and the first visit follows
     the browser.

     Translated rather than transliterated. "Tentativas recentes" is what a
     Brazilian reader expects, not "Recentes tentativas". */

  var STRINGS = {
    en: {},
    pt: {
      tagline: "um honeypot que convida voc\u00ea a atacar",
      lede: "Um servidor SSH, Telnet e HTTP falso num endere\u00e7o p\u00fablico, aceitando " +
            "senhas fracas de prop\u00f3sito e registrando tudo o que acontece depois. " +
            "<strong>Nada do que voc\u00ea enviar \u00e9 executado.</strong> O shell \u00e9 " +
            "fabricado, o sistema de arquivos vive em mem\u00f3ria, e as credenciais que " +
            "voc\u00ea encontrar nele n\u00e3o abrem nada.",
      inviteTitle: "Tente entrar",
      inviteBody: "SSH na 22, Telnet na 23 como um aparelho BusyBox, HTTP na 80 e na " +
                  "8080. Chute uma senha fraca, d\u00ea uma olhada e ache seu pa\u00eds no " +
                  "mapa depois da pr\u00f3xima atualiza\u00e7\u00e3o. Use apenas credenciais " +
                  "inventadas. O mapa mascara parte do seu endere\u00e7o IP; vers\u00f5es " +
                  "antigas dos arquivos p\u00fablicos de indicadores continham IPs completos.",
      containTitle: "Como ele \u00e9 contido",
      fineprint: "Atacar este host \u00e9 convidado. Atacar qualquer outra coisa a partir " +
                 "dele n\u00e3o \u00e9: nenhum canal alcan\u00e7a algo real, encaminhamento " +
                 "de porta e SFTP s\u00e3o recusados, e um download apontado para faixa " +
                 "privada ou para o servi\u00e7o de metadados da nuvem \u00e9 descartado " +
                 "antes de conectar.",
      originTitle: "De onde vem",
      triesTitle: "O que tentam",
      triesNote: "credenciais e comandos",
      attackTitle: "MITRE ATT&CK",
      attackNote: "mapeado por regras em yaml",
      techUnclassified: "As t\u00e9cnicas acima cobrem {classified} de {total} eventos. " +
                  "Os outros {unclassified} n\u00e3o s\u00e3o comandos: tentativas de " +
                  "login, in\u00edcios e fins de sess\u00e3o e outros eventos que nenhuma " +
                  "regra mapeia para uma t\u00e9cnica.",
      recentTitle: "Tentativas recentes",
      recentNote: "endere\u00e7os mascarados, hor\u00e1rios em UTC",
      topCountries: "Pa\u00edses",
      passwords: "Senhas",
      usernames: "Usu\u00e1rios",
      commandsTyped: "Comandos digitados",
      fewer: "menos",
      more: "mais",
      sourceLabel: "C\u00f3digo e descri\u00e7\u00e3o completa:",
      disclaimer: "Tudo nesta p\u00e1gina foi registrado pelo pr\u00f3prio sensor. Os " +
                  "endere\u00e7os de origem aparecem com a parte de host mascarada: " +
                  "endere\u00e7os s\u00e3o reaproveitados, e o CGNAT faz um endere\u00e7o " +
                  "representar milhares de pessoas. S\u00f3 senhas comuns, tentadas de " +
                  "pelo menos cinco endere\u00e7os, aparecem inteiras; o resto fica " +
                  "oculto. As amostras capturadas ficam cifradas e somente leitura, " +
                  "nunca s\u00e3o publicadas, e s\u00f3 o hash delas \u00e9 consultado no " +
                  "VirusTotal.",

      /* dynamic */
      statEvents: "eventos registrados",
      statAddresses: "endere\u00e7os \u00fanicos",
      statCountries: "pa\u00edses",
      statSamples: "amostras capturadas",
      samplesNote: "As amostras em si nunca s\u00e3o publicadas. O <a href=\"https://raw.githubusercontent.com/CarlosZambonii/arapuca/main/iocs/latest-hashes.csv\" target=\"_blank\" rel=\"noopener\">feed p\u00fablico de hashes</a> lista o SHA-256 das amostras capturadas no \u00faltimo dia; os snapshots di\u00e1rios em iocs/ guardam os dias anteriores.",
      statusLive: "dados recentes",
      statusStale: "dados atrasados",
      statusPending: "dados indisponíveis",
      /* The export runs hourly on paper, but GitHub only delivers about
         three successful runs a day, so a snapshot a few hours old is the
         normal state, not a failure. */
      updateCadence: "atualizado algumas vezes ao dia",
      collectingFor: "coletando h\u00e1 ",
      collectingForAtLeast: "coletando h\u00e1 pelo menos ",
      dayOne: "1 dia",
      dayMany: " dias",
      collectingToday: "coletando desde hoje",
      statusCollecting: "sem eventos registrados",
      statusUnavailable: "dados indispon\u00edveis",
      windowPrefix: "\u00faltimos ",
      days30: "30 dias",
      updated: "Atualizado ",
      pending: "dados pendentes",
      copy: "copiar",
      copied: "copiado",
      nothingYet: "nada ainda",
      emptyTitle: "Nada registrado ainda",
      emptyBody: "O sensor est\u00e1 coletando. Tente um dos comandos acima.",
      unavailableBody: "Os dados do sensor n\u00e3o puderam ser carregados. Tente de novo em alguns minutos.",
      ran: "rodou ",
      tried: "tentou ",
      empty: "(vazio)",
      withheld: "(oculta)",
      events: " eventos",
      eventsAddresses: " eventos, ",
      addresses: " endere\u00e7os",
      mapUnavailable: "n\u00e3o foi poss\u00edvel carregar a geometria do mapa",
      mapHint: "arraste para girar, role ou pince para aproximar",
      bootSkip: "qualquer tecla para pular",
      bootSkipBtn: "Pular",
      bootLines: [
        ["arapuca 0.1.0", "c++20, libssh, cpp-httplib"],
        ["bind ssh :22", "ok"],
        ["bind telnet :23", "ok"],
        ["bind http :80 :8080", "ok"],
        ["carregar base geoip de cidades", "ok"],
        ["carregar regras mitre att&ck", "ok"],
        ["montar quarentena, somente leitura", "ok"],
        ["exec desativado em tempo de compila\u00e7\u00e3o", "ok"],
        ["", ""],
        ["ouvindo. tudo abaixo desta linha foi digitado por outra pessoa.", ""]
      ],
      guessTitle: "A sua senha j\u00e1 foi tentada aqui?",
      guessPlaceholder: "digite uma senha",
      guessGo: "verificar",
      guessPrivacy: "A compara\u00e7\u00e3o roda no seu navegador, contra a lista que " +
                    "est\u00e1 nesta p\u00e1gina. O que voc\u00ea digitar n\u00e3o \u00e9 " +
                    "enviado a lugar nenhum e n\u00e3o fica registrado.",
      guessHit: "J\u00c1 TENTARAM",
      guessMiss: "N\u00c3O APARECEU",
      guessTried: "Tentaram essa senha ",
      guessTimes: " vezes nos \u00faltimos 30 dias, a ",
      guessRank: "\u00aa mais tentada aqui.",
      guessTimesPlain: " vezes nos \u00faltimos 30 dias.",
      guessNotInList: "Essa n\u00e3o est\u00e1 entre as mais tentadas neste sensor. " +
                      "Isso n\u00e3o quer dizer que ela seja boa: quer dizer que estes " +
                      "bots, nestes 30 dias, n\u00e3o chegaram nela.",
      guessAgainst: "enviada contra: ",
      pairsTitle: "Combina\u00e7\u00f5es tentadas",
      treemapNote: "A \u00e1rea \u00e9 quantas vezes cada uma foi tentada. Clique numa " +
                   "para test\u00e1-la acima.",
      triesSuffix: " tentativas",
      intentTitle: "Comandos, pelo que serviam",
      intentUnmapped: "Nenhuma regra bateu",
      playbookTitle: "O roteiro que eles rodam",
      playbookPlay: "tocar",
      playbookNote: "Etapa por etapa, na ordem em que o sensor viu, como as regras " +
                    "em yaml leram.",
      tagDigits: "s\u00f3 d\u00edgitos",
      tagSequence: "sequ\u00eancia num\u00e9rica",
      tagKeyboard: "sequ\u00eancia de teclado",
      tagFactory: "padr\u00e3o de f\u00e1brica",
      tagShort: "curta demais",
      tagWord: "palavra de dicion\u00e1rio",
      tagWordDigits: "palavra com n\u00fameros no fim",
      tagLeet: "substitui\u00e7\u00e3o \u00f3bvia de letra",
      shellTitle: "Experimente voc\u00ea mesmo",
      shellNote: "as respostas que o honeypot d\u00e1",
      shellReset: "reiniciar",
      shellPlaceholder: "tente: uname -a",
      shellWelcome: "Voc\u00ea est\u00e1 no shell falso, como um atacante que acertou a " +
                    "senha. Tente ls -la, cat /etc/passwd, cat /opt/app/.env, ps aux, " +
                    "uname -a. Digite help para a lista.",
      shellHelp: "comandos que esta p\u00e1gina responde:",
      shellNoFetch: "O sensor baixaria o arquivo numa thread separada, para uma " +
                    "quarentena cifrada que ele nunca abre. Esta p\u00e1gina n\u00e3o " +
                    "busca nada: ela n\u00e3o vai at\u00e9 a URL de um atacante pelo " +
                    "navegador de quem est\u00e1 lendo.",
      shellClosed: "sess\u00e3o encerrada. use reiniciar para abrir outra.",
      shellCaveat: "Nada aqui alcan\u00e7a uma m\u00e1quina. O sistema de arquivos " +
                   "\u00e9 o do pr\u00f3prio honeypot, e toda credencial nele \u00e9 fabricada.",
      themeLabel: "modo f\u00f3sforo verde",
      zoomIn: "Aproximar",
      zoomOut: "Afastar",
      zoomReset: "Voltar \u00e0 vis\u00e3o inicial",
      replayTitle: "Veja um atacante",
      replayNote: "uma sess\u00e3o real, no ritmo real",
      replayPause: "pausar",
      replayPlay: "tocar",
      replayRestart: "recome\u00e7ar",
      replayCaveat: "Reproduzida com os intervalos que o atacante deixou entre os " +
                    "comandos. Nada foi executado: toda resposta foi fabricada.",
      replayFrom: "sess\u00e3o de ",
      replayPick: "sess\u00f5es:",
      replayOf: " de ",
      replayCommands: " comandos",
      chipAll: "todos",
      svcSsh: "ssh",
      svcTelnet: "telnet",
      svcHttp: "http",
      finderPlaceholder: "seu endere\u00e7o, ex. 203.0.113.x",
      finderGo: "me ache",
      finderHit: "achei voc\u00ea: ",
      finderHitMap: " tentativa(s) suas, destacadas abaixo e no mapa",
      finderMiss: "nada desse endere\u00e7o por aqui ainda. ataque e tente de novo.",
      finderBad: "digite um endere\u00e7o IPv4, ex. 203.0.113.45",
      timelineCaption: "eventos por dia, \u00faltimos 30 dias",
      timelineCaptionHours: "eventos por hora, \u00faltimas 48 horas",
      timelineCaptionSince: "eventos por dia, desde que o sensor ligou",
      timelineAt: " eventos \u00e0s ",
      timelineDay: " eventos em ",
      timelinePartial: " (até agora, período ainda aberto)",
      liveOn: "ao vivo, atualizando sozinho",
      focusCleared: "clique numa origem no mapa para focar",
      focusOn: "focando ",
      newArrivals: " nova(s) tentativa(s)",
      topCities: "Cidades de origem",
      sensorHere: "O sensor fica aqui",
      eventsReceived: " eventos registrados",
      mapCaveatA: "O globo mostra ",
      mapCaveatB: " dos ",
      mapCaveatC: " eventos (",
      mapCaveatD: "). {unlocated} eventos n\u00e3o t\u00eam pa\u00eds na base de " +
                  "GeoIP, ent\u00e3o as listas de pa\u00edses e cidades somam menos que " +
                  "o total.",
      geoCredit: "Dados de IP para localiza\u00e7\u00e3o por ",
      legendNote: "A cor do globo \u00e9 por pa\u00eds, territ\u00f3rios ultramarinos " +
                  "inclusive. As bolinhas s\u00e3o as cidades de onde vieram as tentativas.",
      showMore: "ver mais {n}",
      showLess: "ver menos",
      foldedTitle: "{n} linhas iguais seguidas"
    }
  };

  var FALLBACK = {
    statEvents: "events recorded",
    statAddresses: "unique addresses",
    statCountries: "countries",
    statSamples: "samples captured",
    samplesNote: "The samples themselves are never published. The <a href=\"https://raw.githubusercontent.com/CarlosZambonii/arapuca/main/iocs/latest-hashes.csv\" target=\"_blank\" rel=\"noopener\">public hash feed</a> lists the SHA-256 of the samples captured in the last day; the daily snapshots in iocs/ hold the days before.",
    statusLive: "recent data",
    statusStale: "data delayed",
    statusPending: "data unavailable",
    updateCadence: "updated a few times a day",
    collectingFor: "collecting for ",
    collectingForAtLeast: "collecting for at least ",
    dayOne: "1 day",
    dayMany: " days",
    collectingToday: "collecting since today",
    statusCollecting: "no events recorded",
    statusUnavailable: "data unavailable",
    windowPrefix: "last ",
    days30: "30 days",
    updated: "Updated ",
    pending: "data pending",
    copy: "copy",
    copied: "copied",
    nothingYet: "nothing yet",
    emptyTitle: "Nothing recorded yet",
    emptyBody: "The sensor is collecting. Try one of the commands above.",
    unavailableBody: "The sensor's data could not be loaded. Try again in a few minutes.",
    ran: "ran ",
    tried: "tried ",
    empty: "(empty)",
    withheld: "(withheld)",
    events: " events",
    eventsAddresses: " events, ",
    addresses: " addresses",
    mapUnavailable: "map geometry could not be loaded",
    mapHint: "drag to spin, scroll or pinch to zoom",
    bootSkip: "press any key to skip",
    bootSkipBtn: "Skip",
    bootLines: [
      ["arapuca 0.1.0", "c++20, libssh, cpp-httplib"],
      ["bind ssh :22", "ok"],
      ["bind telnet :23", "ok"],
      ["bind http :80 :8080", "ok"],
      ["load geoip city database", "ok"],
      ["load mitre att&ck rules", "ok"],
      ["mount quarantine, read only", "ok"],
      ["exec disabled at compile time", "ok"],
      ["", ""],
      ["listening. everything below this line was typed by someone else.", ""]
    ],
    guessTitle: "Has your password been tried here?",
    guessPlaceholder: "type a password",
    guessGo: "check",
    guessPrivacy: "The check runs in your browser against the list on this page. What " +
                  "you type is not sent anywhere and is not recorded.",
    guessHit: "ALREADY TRIED",
    guessMiss: "NOT SEEN",
    guessTried: "This one was tried ",
    guessTimes: " times in the last 30 days, the ",
    guessRank: " most tried here.",
    guessTimesPlain: " times in the last 30 days.",
    guessNotInList: "It is not among the most tried at this sensor. That does not make " +
                    "it a good password: it means these bots, in these 30 days, did not " +
                    "get to it.",
    guessAgainst: "sent against: ",
    pairsTitle: "Pairs tried",
    treemapNote: "Area is how often each was tried. Click one to check it above.",
    showMore: "show {n} more",
    showLess: "show less",
    foldedTitle: "{n} identical lines in a row",
    triesSuffix: " tries",
    intentTitle: "Commands, by what they were for",
    intentUnmapped: "No rule matched",
    playbookTitle: "The script they run",
    playbookPlay: "play",
    techUnclassified: "The techniques above cover {classified} of {total} events. " +
                  "The other {unclassified} are not commands: login attempts, " +
                  "session starts and ends, and other events no rule maps to " +
                  "a technique.",
    playbookNote: "Stage by stage, in the order the sensor saw it, as the yaml rules read it.",
    tagDigits: "digits only",
    tagSequence: "a counting sequence",
    tagKeyboard: "a row of the keyboard",
    tagFactory: "a factory default",
    tagShort: "shorter than eight",
    tagWord: "a dictionary word",
    tagWordDigits: "a word with digits after it",
    tagLeet: "an obvious letter swap",
    shellTitle: "Try it yourself",
    shellNote: "the answers the honeypot gives",
    shellReset: "reset",
    shellPlaceholder: "try: uname -a",
    shellWelcome: "You are in the fake shell, as an attacker who guessed the password " +
                  "would be. Try ls -la, cat /etc/passwd, cat /opt/app/.env, ps aux, " +
                  "uname -a. Type help for the list.",
    shellHelp: "commands this page answers:",
    shellNoFetch: "The sensor would fetch the file on a worker thread, into an " +
                  "encrypted quarantine it never opens. This page fetches nothing: " +
                  "it will not go to an attacker's URL from a reader's browser.",
    shellClosed: "session closed. use reset to open another.",
    shellCaveat: "Nothing here reaches a machine. The filesystem is the honeypot's own, " +
                 "and every credential in it is fabricated.",
    themeLabel: "phosphor mode",
    zoomIn: "Zoom in",
    zoomOut: "Zoom out",
    zoomReset: "Reset the view",
    replayTitle: "Watch an attacker",
    replayNote: "a real session, at its real pace",
    replayPause: "pause",
    replayPlay: "play",
    replayRestart: "restart",
    replayCaveat: "Played back at the gaps the attacker left between commands. " +
                  "Nothing ran: every answer was fabricated.",
    replayFrom: "session from ",
    replayPick: "sessions:",
    replayOf: " of ",
    replayCommands: " commands",
    chipAll: "all",
    svcSsh: "ssh",
    svcTelnet: "telnet",
    svcHttp: "http",
    finderPlaceholder: "your address, e.g. 203.0.113.x",
    finderGo: "find me",
    finderHit: "found you: ",
    finderHitMap: " of your attempts, lit below and on the map",
    finderMiss: "nothing from that address yet. attack it and try again.",
    finderBad: "type an IPv4 address, e.g. 203.0.113.45",
    timelineCaption: "events per day, last 30 days",
    timelineCaptionHours: "events per hour, last 48 hours",
    timelineCaptionSince: "events per day, since the sensor came up",
    timelineAt: " events at ",
    timelineDay: " events on ",
    timelinePartial: " (so far, period still open)",
    liveOn: "live, refreshing on its own",
    focusCleared: "click an origin on the map to focus it",
    focusOn: "focusing ",
    newArrivals: " new attempt(s)",
    topCities: "Top cities",
    sensorHere: "The sensor lives here",
    eventsReceived: " events recorded",
    mapCaveatA: "The globe places ",
    mapCaveatB: " of ",
    mapCaveatC: " events (",
    mapCaveatD: "). {unlocated} events have no country in the GeoIP " +
                "database, so the country and city lists add up to less than " +
                "the total.",
    geoCredit: "IP geolocation data by "
  };

  var lang = "en";

  function t(key) {
    var table = STRINGS[lang] || {};
    return table[key] || FALLBACK[key] || key;
  }

  function applyLanguage(next) {
    lang = STRINGS[next] ? next : "en";
    regionNames = null;
    document.documentElement.setAttribute("lang", lang === "pt" ? "pt-BR" : "en");

    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      if (!node.dataset.enText) { node.dataset.enText = node.textContent; }
      var value = (STRINGS[lang] || {})[node.dataset.i18n];
      node.textContent = value || node.dataset.enText;
    });
    document.querySelectorAll("[data-i18n-html]").forEach(function (node) {
      if (!node.dataset.enHtml) { node.dataset.enHtml = node.innerHTML; }
      var value = (STRINGS[lang] || {})[node.dataset.i18nHtml];
      node.innerHTML = value || node.dataset.enHtml;
    });

    /* A control with no text of its own carries its name in aria-label, and
       a label left in English is unreadable to a Portuguese screen reader. */
    document.querySelectorAll("[data-i18n-label]").forEach(function (node) {
      if (!node.dataset.enLabel) { node.dataset.enLabel = node.getAttribute("aria-label") || ""; }
      var value = (STRINGS[lang] || {})[node.dataset.i18nLabel] || node.dataset.enLabel;
      node.setAttribute("aria-label", value);
      node.setAttribute("title", value);
    });

    document.querySelectorAll("[data-i18n-ph]").forEach(function (node) {
      if (!node.dataset.enPh) { node.dataset.enPh = node.getAttribute("placeholder") || ""; }
      var value = (STRINGS[lang] || {})[node.dataset.i18nPh] || node.dataset.enPh;
      node.setAttribute("placeholder", value);
    });

    document.querySelectorAll(".lang-btn").forEach(function (button) {
      button.setAttribute("aria-pressed", button.dataset.lang === lang ? "true" : "false");
    });

    try { localStorage.setItem("arapuca-lang", lang); } catch (error) { /* private window */ }

    if (state.data) { render(); }
  }

  /* Country names arrive from GeoIP in English. Intl.DisplayNames is built
     into the browser and gives the idiomatic name in any language, so there
     is no table to ship and nothing to keep in sync: "Russian Federation"
     becomes "R\u00fassia" rather than a literal translation. Older browsers
     without it keep the English name. */
  var regionNames = null;
  function countryName(row) {
    // Two shapes reach this: the country rank carries {name, iso2}, the map
    // origins carry {country, country_iso}. Both are a country.
    var english = row.name || row.country || "";
    var iso = row.iso2 || row.country_iso || "";
    if (lang === "en") { return english; }
    try {
      if (!regionNames) {
        regionNames = new Intl.DisplayNames(["pt-BR"], { type: "region" });
      }
      return (iso && regionNames.of(iso)) || english;
    } catch (error) {
      return english;
    }
  }

  function initialLanguage() {
    try {
      var stored = localStorage.getItem("arapuca-lang");
      if (stored && STRINGS[stored]) { return stored; }
    } catch (error) { /* blocked storage, fall through to the browser */ }
    var preferred = (navigator.language || "en").toLowerCase();
    return preferred.indexOf("pt") === 0 ? "pt" : "en";
  }

  function el(id) { return document.getElementById(id); }
  function num(value) { return (value || 0).toLocaleString("en-US"); }
  // count(*) is events. Snapshots from before the rename called the
  // field attacks; read either, label it events.
  function eventsOf(row) { return (row && (row.events != null ? row.events : row.attacks)) || 0; }

  /* Timestamps arrive as ISO strings, sometimes with fractional seconds
     ("2026-12-10T09:27:50.176065Z"). A Date parses both shapes, so format
     from the parsed value and never from the raw string, and always name the
     zone: the sensor, the export and this page all speak UTC. */
  function pad2(n) { return (n < 10 ? "0" : "") + n; }
  function formatStamp(iso) {
    var date = new Date(iso || "");
    if (!isNaN(date.getTime())) {
      return date.getUTCFullYear() + "-" + pad2(date.getUTCMonth() + 1) + "-" + pad2(date.getUTCDate()) +
        " " + pad2(date.getUTCHours()) + ":" + pad2(date.getUTCMinutes()) + ":" +
        pad2(date.getUTCSeconds()) + " UTC";
    }
    return String(iso || "").replace(/\.\d+/, "").replace("T", " ").replace("Z", " UTC");
  }
  var MONTHS_SHORT = {
    en: ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
    pt: ["jan", "fev", "mar", "abr", "mai", "jun", "jul", "ago", "set", "out", "nov", "dez"]
  };
  function monthShort(date) {
    return (MONTHS_SHORT[lang] || MONTHS_SHORT.en)[date.getUTCMonth()];
  }
  /* "09 Dec 14:33" / "09 dez 14:33": day and hour, the two things that tell
     two sessions from the same country apart. */
  function formatShortDayTime(iso) {
    var date = new Date(iso || "");
    if (isNaN(date.getTime())) { return (iso || "").slice(0, 10); }
    return pad2(date.getUTCDate()) + " " + monthShort(date) + " " +
      pad2(date.getUTCHours()) + ":" + pad2(date.getUTCMinutes());
  }

  function text(node, value) { node.textContent = value; return node; }

  /* ---------- the invitation ---------- */

  function renderCommands(target) {
    // Before the first export the address is unknown. A placeholder that
    // reads as a template is clearer than prose inside a shell command.
    var host = target || "<host>";
    // One line per door the sensor keeps open, in the order the invitation
    // names them: SSH on 22, Telnet on 23, and the HTTP panel on both 80 and
    // 8080. A visitor who copies all four has knocked on every surface.
    var lines = [
      { parts: ["ssh ", "root@" + host], hint: "try 123456, admin, root" },
      { parts: ["telnet ", host], hint: "a busybox device, try root / xc3511" },
      { parts: ["curl ", "http://" + host + "/.env"], hint: "a decoy file" },
      { parts: ["curl -d ", "'user=admin&pass=admin' http://" + host + ":8080/admin"], hint: "the fake panel, second door" }
    ];

    var holder = el("commands");
    holder.textContent = "";

    lines.forEach(function (line) {
      var row = document.createElement("div");
      row.className = "cmd";

      var code = document.createElement("code");
      var prompt = document.createElement("span");
      prompt.className = "prompt";
      prompt.textContent = "$ ";
      code.appendChild(prompt);
      code.appendChild(document.createTextNode(line.parts[0]));
      var arg = document.createElement("span");
      arg.className = "arg";
      arg.textContent = line.parts[1];
      code.appendChild(arg);
      row.appendChild(code);

      var button = document.createElement("button");
      button.className = "copy";
      button.type = "button";
      button.textContent = t("copy");
      button.addEventListener("click", function () {
        var full = line.parts.join("");
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(full).then(function () {
            button.textContent = t("copied");
            button.dataset.done = "1";
            setTimeout(function () {
              button.textContent = t("copy");
              delete button.dataset.done;
            }, 1600);
          }, function () { selectText(code); });
        } else {
          selectText(code);
        }
      });
      row.appendChild(button);
      holder.appendChild(row);
    });
  }

  function selectText(node) {
    var range = document.createRange();
    range.selectNodeContents(node);
    var selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  }

  /* ---------- counters ---------- */

  var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* Count a number up to its target. A static figure says the same thing, but
     a counter that climbs on load, and ticks when the live refresh bumps it,
     is what makes the page read as a thing that is happening rather than a
     snapshot. Reduced motion jumps straight to the value. */
  function animateCount(node, to) {
    var from = Number(node.dataset.value || 0);
    node.dataset.value = to;
    if (reducedMotion || from === to) { node.textContent = num(to); return; }
    var start = null;
    var duration = Math.min(1100, 350 + Math.abs(to - from) * 4);
    function step(now) {
      if (start === null) { start = now; }
      var k = Math.min(1, (now - start) / duration);
      var eased = 1 - Math.pow(1 - k, 3);
      node.textContent = num(Math.round(from + (to - from) * eased));
      if (k < 1) { requestAnimationFrame(step); }
    }
    requestAnimationFrame(step);
  }

  // Kept across renders so a reused tile animates from its last value, not
  // from zero, when the live refresh brings new numbers.
  var statNodes = {};

  // The last value each tile showed. A language switch rebuilds the tiles
  // from scratch, and a fresh node with no memory would count up from zero
  // through figures that never happened. Seeding the new node with the old
  // value makes the switch show the final figure straight away.
  var lastStatValues = {};

  function renderStats(totals) {
    // Four, not five. Five tiles leave one alone in a row at phone width,
    // and session count is the least interesting of them to a visitor.
    var items = [
      { key: "events", n: totals.events, k: t("statEvents"), cool: false },
      { key: "attackers", n: totals.attackers, k: t("statAddresses"), cool: false },
      { key: "countries", n: totals.countries, k: t("statCountries"), cool: false },
      { key: "samples", n: totals.samples, k: t("statSamples"), cool: true }
    ];

    var holder = el("stats");
    holder.textContent = "";
    statNodes = {};
    items.forEach(function (item) {
      var box = document.createElement("div");
      box.className = "stat" + (item.cool ? " cool" : "");
      var n = document.createElement("span");
      n.className = "n";
      var k = document.createElement("span");
      k.className = "k";
      k.textContent = item.k;
      box.appendChild(n);
      box.appendChild(k);
      holder.appendChild(box);
      statNodes[item.key] = n;
      // Seed with the value the tile already showed, so animateCount sees
      // from === to on a language switch and writes the figure directly.
      n.dataset.value = lastStatValues[item.key] || 0;
      animateCount(n, item.n || 0);
      lastStatValues[item.key] = item.n || 0;
    });

    // The samples are never published; the note points at the public hash
    // feed instead, and only while there is anything captured to point at.
    var note = el("samples-note");
    if (note) { note.hidden = !(totals.samples > 0); }
  }

  /* ---------- ranked lists ---------- */

  /* The export aggregates withheld values into one line ("[username
     withheld]", "[command withheld]"), but an older snapshot can carry the
     same label several times over, once per slice it was counted in. Merge
     identical labels, adding their values, so the list shows one row per
     thing. A single aggregated line passes through untouched. */
  function mergeRows(rows) {
    var merged = [];
    var byKey = {};
    (rows || []).forEach(function (row) {
      var key = (row.label || "") + "\u0000" + (row.key || "");
      if (byKey[key]) {
        byKey[key].value += row.value || 0;
        return;
      }
      var copy = { label: row.label, value: row.value || 0 };
      if (row.key) { copy.key = row.key; }
      byKey[key] = copy;
      merged.push(copy);
    });
    return merged;
  }

  // How many rows a ranked list shows on a phone before "show more".
  var RANK_SHORT = 5;

  function renderRank(id, rows, cool, onPick) {
    var holder = el(id);
    holder.textContent = "";

    if (!rows || !rows.length) {
      var none = document.createElement("div");
      none.className = "row";
      none.appendChild(text(document.createElement("span"), t("nothingYet"))).className = "label";
      holder.appendChild(none);
      return;
    }

    rows = mergeRows(rows);
    var top = rows.reduce(function (max, row) { return Math.max(max, row.value); }, 0) || 1;

    rows.forEach(function (row, index) {
      var line = document.createElement("div");
      line.className = "row" + (cool ? " cool" : "");
      if (row.key) { line.dataset.key = row.key; }
      if (onPick && row.key) {
        line.classList.add("clickable");
        line.addEventListener("click", function () { onPick(row.key); });
      }

      var bar = document.createElement("div");
      bar.className = "bar";
      bar.style.width = Math.max(2, (row.value / top) * 100) + "%";
      line.appendChild(bar);

      var label = document.createElement("span");
      label.className = "label";
      label.textContent = row.label;
      label.title = row.label;
      line.appendChild(label);

      // A row that does not already mean something when clicked opens
      // instead, because the text that gets cut off here is the most
      // interesting on the page: a dropper's whole command line.
      if (!onPick || !row.key) {
        line.classList.add("openable");
        line.addEventListener("click", function () {
          line.classList.toggle("open");
        });
      }

      var value = document.createElement("span");
      value.className = "value";
      value.textContent = num(row.value);
      line.appendChild(value);

      if (index >= RANK_SHORT) { line.classList.add("extra"); }
      holder.appendChild(line);
    });

    // On a phone the two place lists were 24 rows stacked; past the first
    // few, a row waits behind a button. The stylesheet only hides them on a
    // narrow screen, so the button does nothing visible on a desktop.
    holder.classList.toggle("folds", rows.length > RANK_SHORT);
    if (rows.length > RANK_SHORT) {
      var more = document.createElement("button");
      more.type = "button";
      more.className = "rank-more";
      var label = function () {
        more.textContent = holder.classList.contains("open")
          ? t("showLess")
          : t("showMore").replace("{n}", rows.length - RANK_SHORT);
      };
      label();
      more.addEventListener("click", function () {
        holder.classList.toggle("open");
        label();
      });
      holder.appendChild(more);
    }
  }

  /* ---------- the map ---------- */

  var SVG_NS = "http://www.w3.org/2000/svg";
  var animation = null;

  function svgEl(name, attrs) {
    var node = document.createElementNS(SVG_NS, name);
    Object.keys(attrs || {}).forEach(function (key) {
      if (attrs[key] !== null && attrs[key] !== undefined) {
        node.setAttribute(key, attrs[key]);
      }
    });
    return node;
  }

  function sizeMap(svg) {
    var frame = document.querySelector(".map-frame");
    var width = Math.max(280, frame.clientWidth - 16);
    // A globe wants a square, within reason: capped so it cannot push the
    // headline beside it off a laptop screen.
    var height = Math.round(Math.max(260, Math.min(width * 0.98, 520)));
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("width", width);
    svg.setAttribute("height", height);
    return { width: width, height: height, frame: frame };
  }

  function mapUnavailable() {
    var svg = el("map");
    svg.textContent = "";
    viewport = null;
    zoomables = [];
    var box = sizeMap(svg);
    var label = svgEl("text", {
      x: box.width / 2, y: box.height / 2, "text-anchor": "middle",
      fill: "#5e6e86", "font-family": "IBM Plex Mono, monospace", "font-size": 12
    });
    label.textContent = t("mapUnavailable");
    svg.appendChild(label);
  }

  /* Two hex colours, mixed in sRGB. A dependency on a whole scale package
     would cost more than the eight lines it replaces. */
  function mixer(from, to) {
    function parse(hex) {
      return [
        parseInt(hex.slice(1, 3), 16),
        parseInt(hex.slice(3, 5), 16),
        parseInt(hex.slice(5, 7), 16)
      ];
    }
    var a = parse(from), b = parse(to);
    return function (k) {
      var x = Math.max(0, Math.min(1, k));
      return "rgb(" +
        Math.round(a[0] + (b[0] - a[0]) * x) + "," +
        Math.round(a[1] + (b[1] - a[1]) * x) + "," +
        Math.round(a[2] + (b[2] - a[2]) * x) + ")";
    };
  }

  /* One custom property, as a string. The themes move colours that are not
     only applied by the stylesheet: the globe mixes its own shades and has to
     be able to ask what the current palette says. */
  function token(name, fallback) {
    var value = getComputedStyle(document.documentElement).getPropertyValue(name);
    return (value || "").trim() || fallback;
  }

  function showTip(frame, event, lines) {
    var tip = el("tip");
    tip.textContent = "";
    lines.forEach(function (line, index) {
      var row = document.createElement("div");
      if (index > 0) { row.className = "c"; }
      row.textContent = line;
      tip.appendChild(row);
    });
    var bounds = frame.getBoundingClientRect();
    tip.style.left = (event.clientX - bounds.left) + "px";
    tip.style.top = (event.clientY - bounds.top) + "px";
    tip.hidden = false;
  }

  function hideTip() { el("tip").hidden = true; }

  /* A great circle between two points, sampled into a line the projection
     can draw. Straight on a globe, curved on a flat map, which is both
     correct and what makes it read as a trajectory. */
  function arcBetween(path, from, to) {
    var along = d3.geoInterpolate(from, to);
    var points = [];
    for (var i = 0; i <= 36; i += 1) {
      points.push(along(i / 36));
    }
    return path({ type: "LineString", coordinates: points });
  }

  /* ---------- zooming the map, not the page ---------- */

  /* Everything the map draws goes into one group, and the group is given a
     transform. The alternative, reprojecting 170 country outlines on every
     wheel tick, is correct and drops frames; a transform is one attribute
     write. What a transform gets wrong is scale: strokes are handled in the
     stylesheet with non-scaling-stroke, and the handful of nodes whose size
     is a radius rather than a stroke are counter scaled here, so a city dot
     stays a dot instead of swelling into a blob at twelve times. */

  var MAX_ZOOM = 14;
  var view = { k: 1, x: 0, y: 0 };
  var viewport = null;
  var zoomables = [];
  var mapBox = { width: 0, height: 0 };

  function clampView() {
    view.k = Math.max(1, Math.min(MAX_ZOOM, view.k));
    if (view.k === 1) { view.x = 0; view.y = 0; return; }
    // Translation is bounded so the sphere can never be dragged off the
    // frame and left showing an empty rectangle.
    view.x = Math.min(0, Math.max(mapBox.width * (1 - view.k), view.x));
    view.y = Math.min(0, Math.max(mapBox.height * (1 - view.k), view.y));
  }

  function applyView() {
    if (!viewport) { return; }
    clampView();
    viewport.setAttribute("transform",
      "translate(" + view.x.toFixed(2) + "," + view.y.toFixed(2) + ") scale(" + view.k.toFixed(4) + ")");

    var inverse = 1 / view.k;
    zoomables.forEach(function (item) {
      if (item.r !== undefined) {
        item.node.setAttribute("r", (item.r * inverse).toFixed(2));
      } else {
        item.node.setAttribute("transform",
          "translate(" + item.cx.toFixed(2) + "," + item.cy.toFixed(2) + ") " +
          "scale(" + inverse.toFixed(4) + ") " +
          "translate(" + (-item.cx).toFixed(2) + "," + (-item.cy).toFixed(2) + ")");
      }
    });

    var zoomed = view.k > 1.001;
    var svg = el("map");
    if (svg) { svg.classList.toggle("zoomed", zoomed); }
    // The reset also puts the rotation back, so it is useful even at a
    // zoom of one and is never disabled.
  }

  /* A point in the coordinates the map is drawn in, from a pointer event.
     The element is laid out at whatever width the column gives it, so the
     viewBox and the client rectangle are not the same ruler. */
  function mapPoint(svg, clientX, clientY) {
    var rect = svg.getBoundingClientRect();
    if (!rect.width || !rect.height) { return null; }
    return {
      x: (clientX - rect.left) * (mapBox.width / rect.width),
      y: (clientY - rect.top) * (mapBox.height / rect.height)
    };
  }

  function zoomAbout(factor, x, y) {
    var next = Math.max(1, Math.min(MAX_ZOOM, view.k * factor));
    if (next === view.k) { return; }
    // Keep whatever is under (x, y) under (x, y).
    view.x = x - (x - view.x) * (next / view.k);
    view.y = y - (y - view.y) * (next / view.k);
    view.k = next;
    applyView();
  }

  function zoomCentre(factor) {
    zoomAbout(factor, mapBox.width / 2, mapBox.height / 2);
  }

  /* Pixels of drag into degrees of rotation. Divided by the zoom, so that
     magnified the globe still turns at the speed the hand expects. */
  function dragDegrees(pixels) {
    var across = mapBox.width || 1;
    return (pixels / across) * 200 / Math.max(1, view.k);
  }

  function resetView() {
    view.k = 1;
    view.x = 0;
    view.y = 0;
    globe.rotate = [26, -8];
    globe.spin = true;
    if (globe.draw) { globe.draw(); }
    applyView();
  }

  function panBy(dx, dy) {
    if (view.k <= 1) { return; }
    view.x += dx;
    view.y += dy;
    applyView();
  }

  function bindMapGestures() {
    var svg = el("map");
    if (!svg || svg.dataset.gestures === "1") { return; }
    svg.dataset.gestures = "1";

    // Not passive: the point of the exercise is to take the wheel away from
    // the page, so the handler has to be allowed to prevent the default.
    svg.addEventListener("wheel", function (event) {
      event.preventDefault();
      var at = mapPoint(svg, event.clientX, event.clientY);
      if (!at) { return; }
      // deltaMode 1 is lines and 2 is pages. Left unnormalised, one notch of
      // a Firefox wheel moves many times further than the same notch in
      // Chrome.
      var unit = event.deltaMode === 1 ? 16 : (event.deltaMode === 2 ? 100 : 1);
      // About the centre, not the pointer: on a sphere you bring a place to
      // the middle by spinning it, and zooming into a corner would leave the
      // globe half out of the frame with the drag still rotating it.
      zoomCentre(Math.exp(-event.deltaY * unit * 0.002));
      hideTip();
    }, { passive: false });

    svg.addEventListener("dblclick", function () { zoomCentre(1.8); });

    // Pointer events rather than mouse plus touch, so one code path covers a
    // mouse, a trackpad, a pen and two fingers.
    var active = {};
    var count = 0;
    var dragging = false;
    var pinch = null;

    function ids() { return Object.keys(active); }

    function midpoint() {
      var keys = ids();
      var a = active[keys[0]], b = active[keys[1]];
      return {
        x: (a.x + b.x) / 2,
        y: (a.y + b.y) / 2,
        distance: Math.hypot(a.x - b.x, a.y - b.y)
      };
    }

    svg.addEventListener("pointerdown", function (event) {
      globeInteracted();
      // One finger belongs to the page until the visitor has zoomed in. Two
      // fingers are always ours, and a mouse is always ours.
      if (event.pointerType === "touch" && count === 0 && view.k <= 1) {
        active[event.pointerId] = mapPoint(svg, event.clientX, event.clientY);
        count += 1;
        return;
      }
      var at = mapPoint(svg, event.clientX, event.clientY);
      if (!at) { return; }
      active[event.pointerId] = at;
      count += 1;
      hideTip();

      if (count === 2) {
        dragging = false;
        pinch = midpoint();
        svg.classList.remove("grabbing");
      } else if (count === 1) {
        dragging = true;
        svg.classList.add("grabbing");
        try { svg.setPointerCapture(event.pointerId); } catch (error) { /* detached */ }
      }
    });

    svg.addEventListener("pointermove", function (event) {
      var tracked = active[event.pointerId];
      if (!tracked) { return; }
      var at = mapPoint(svg, event.clientX, event.clientY);
      if (!at) { return; }

      if (count >= 2 && pinch) {
        active[event.pointerId] = at;
        var now = midpoint();
        if (pinch.distance > 0 && now.distance > 0) {
          zoomCentre(now.distance / pinch.distance);
          rotateBy(dragDegrees(now.x - pinch.x), -dragDegrees(now.y - pinch.y));
        }
        pinch = now;
        return;
      }

      if (dragging) {
        globeInteracted();
        // Dragging spins the sphere rather than sliding a picture: across
        // the full width of the frame is a bit over half a turn, which is
        // the rate that feels like a hand on a physical globe.
        rotateBy(dragDegrees(at.x - tracked.x), -dragDegrees(at.y - tracked.y));
        active[event.pointerId] = at;
      } else {
        active[event.pointerId] = at;
      }
    });

    function release(event) {
      if (!active[event.pointerId]) { return; }
      delete active[event.pointerId];
      count = Math.max(0, count - 1);
      if (count < 2) { pinch = null; }
      if (count === 0) {
        dragging = false;
        svg.classList.remove("grabbing");
      }
      try { svg.releasePointerCapture(event.pointerId); } catch (error) { /* already gone */ }
    }
    svg.addEventListener("pointerup", release);
    svg.addEventListener("pointercancel", release);
    svg.addEventListener("pointerleave", release);

    // Keyboard, because a map that only answers to a mouse is a map half the
    // visitors cannot use.
    svg.addEventListener("keydown", function (event) {
      var step = 8;
      var handled = true;
      globeInteracted();
      switch (event.key) {
        case "ArrowLeft": rotateBy(-step, 0); break;
        case "ArrowRight": rotateBy(step, 0); break;
        case "ArrowUp": rotateBy(0, step); break;
        case "ArrowDown": rotateBy(0, -step); break;
        case "+": case "=": zoomCentre(1.4); break;
        case "-": case "_": zoomCentre(1 / 1.4); break;
        case "0": resetView(); break;
        default: handled = false;
      }
      if (handled) { event.preventDefault(); }
    });

    var guess = el("guess-input");
    if (guess) {
      el("guess-go").addEventListener("click", checkGuess);
      guess.addEventListener("keydown", function (event) {
        if (event.key === "Enter") { event.preventDefault(); checkGuess(); }
      });
    }
    var play = el("playbook-play");
    if (play) { play.addEventListener("click", playPlaybook); }

    el("zoom-in").addEventListener("click", function () { zoomCentre(1.6); });
    el("zoom-out").addEventListener("click", function () { zoomCentre(1 / 1.6); });
    el("zoom-reset").addEventListener("click", resetView);
  }

  /* ---------- the globe ---------- */

  /* An orthographic projection rather than a flat map. The page is meant to
     be shown to a room, and a sphere that spins under the pointer says "the
     whole planet is knocking on one box in Sao Paulo" in a way a rectangle
     never did. The cost is real: rotating reprojects every outline, where a
     flat map could transform one group and be done. So the redraw is
     throttled while it spins, and the zoom stays a transform on the group. */

  var globe = {
    // d3 rotate is [lambda, phi]: the centre of the disc is at lon -lambda,
    // lat -phi. The default puts the Atlantic in the middle, which is where
    // the sensor and most of its traffic both are.
    rotate: [26, -8],
    spin: true,
    lastInput: 0,
    draw: null,
    frontOf: null
  };
  var SPIN_PER_SECOND = 3.2;   // degrees
  var SPIN_RESUME_MS = 7000;

  function globeInteracted() {
    globe.spin = false;
    globe.lastInput = Date.now();
  }

  function rotateBy(dLambda, dPhi) {
    globe.rotate[0] = (globe.rotate[0] + dLambda) % 360;
    // Stop short of the poles: past them the globe flips over and the
    // gesture reverses under the hand.
    globe.rotate[1] = Math.max(-82, Math.min(82, globe.rotate[1] + dPhi));
    if (globe.draw) { globe.draw(); }
  }

  function renderMap() {
    var svg = el("map");
    if (!window.d3 || !d3.geoOrthographic || !window.topojson || !state.world) {
      mapUnavailable();
      return;
    }

    if (animation) { cancelAnimationFrame(animation); animation = null; }

    var data = state.data || {};
    var byId = {};
    var topCountry = 1;
    (data.countries || []).forEach(function (country) {
      if (!country.id) { return; }
      byId[String(Number(country.id))] = country;
      topCountry = Math.max(topCountry, eventsOf(country));
    });

    /* Origins from a single attacker carry no city or coordinates (the
       export withholds them); they are listed by country, not drawn. */
    var origins = (data.origins || []).filter(function (origin) {
      return typeof origin.lat === "number" && typeof origin.lon === "number";
    }).slice(0, 60);
    var sensor = data.sensor_location || null;
    var topOrigin = origins.reduce(function (max, o) { return Math.max(max, eventsOf(o)); }, 1);

    svg.textContent = "";
    var box = sizeMap(svg);
    mapBox = { width: box.width, height: box.height };
    zoomables = [];

    svg.appendChild(globeDefs());
    viewport = svgEl("g", { class: "viewport" });
    svg.appendChild(viewport);

    var countries = topojson.feature(state.world, state.world.objects.countries);
    // Room for the halo outside the limb, which is drawn at radius + 9 and
    // was being clipped by the frame.
    var radius = Math.min(box.width, box.height) / 2 - 14;
    var projection = d3.geoOrthographic()
      .translate([box.width / 2, box.height / 2])
      .scale(radius)
      .rotate(globe.rotate)
      .clipAngle(90);
    var path = d3.geoPath(projection);

    // Logarithmic, not linear and not square root. Real traffic is one
    // persistent brute forcer and a long tail: a single address accounted
    // for 718 of 756 located events here, and under either of the other two
    // ramps every other country and every other city collapsed into the
    // background. A log ramp keeps the dominant source dominant and still
    // leaves a single attempt visible.
    function ramp(top) {
        var span = Math.log1p(top) || 1;
        return function (value) {
            return Math.min(1, Math.log1p(Math.max(0, value)) / span);
        };
    }
    var shade = mixer(token("--map-low", "#1b2433"), token("--map-high", "#7a5a2c"));
    var countryWeight = ramp(topCountry);
    var originWeight = ramp(topOrigin);
    function colour(events) { return shade(countryWeight(events)); }

    // Whether a point is on the half of the sphere facing us. d3 clips the
    // outlines for us; a circle positioned by hand has to be asked.
    function front(coords) {
      var r = projection.rotate();
      return d3.geoDistance(coords, [-r[0], -r[1]]) < Math.PI / 2 - 0.02;
    }
    globe.frontOf = front;

    // --- the sphere itself ------------------------------------------------
    viewport.appendChild(svgEl("circle", {
      class: "atmosphere",
      cx: box.width / 2, cy: box.height / 2, r: radius + 9
    }));
    var sphere = svgEl("path", { class: "sphere" });
    viewport.appendChild(sphere);
    var graticule = svgEl("path", { class: "graticule" });
    viewport.appendChild(graticule);
    var grid = d3.geoGraticule().step([20, 20])();

    // --- countries, as context under the lines ---------------------------
    var land = svgEl("g", {});
    var lands = [];
    countries.features.forEach(function (feature) {
      var hit = byId[String(Number(feature.id))];
      var shape = svgEl("path", {
        class: "land" + (hit ? " hit" : ""),
        fill: hit ? colour(eventsOf(hit)) : null
      });
      if (hit) {
        shape.addEventListener("mousemove", function (event) {
          showTip(box.frame, event, [
            countryName(hit),
            num(eventsOf(hit)) + (hit.attackers != null
              ? t("eventsAddresses") + num(hit.attackers) + t("addresses") : "")
          ]);
        });
        shape.addEventListener("mouseleave", hideTip);
      }
      lands.push({ node: shape, feature: feature });
      land.appendChild(shape);
    });
    viewport.appendChild(land);

    var drawn = [];
    var arcNodes = [];
    var dotNodes = [];
    var homeNode = null;
    var home = sensor ? [sensor.lon, sensor.lat] : null;
    mapIndex = {};

    if (sensor && origins.length) {
      // --- attack lines ---------------------------------------------------
      var arcs = svgEl("g", {});
      origins.forEach(function (origin, index) {
        var from = [origin.lon, origin.lat];
        var weight = originWeight(eventsOf(origin));
        var arcPath = svgEl("path", {
          class: "arc",
          "stroke-width": (0.55 + weight * 1.5).toFixed(2),
          "stroke-opacity": (0.3 + weight * 0.45).toFixed(2)
        });
        arcs.appendChild(arcPath);
        arcNodes.push({ node: arcPath, from: from });
        var key = originKey(origin);
        mapIndex[key] = { arc: arcPath, dot: null, iso: (origin.iso2 || origin.country_iso || "") };
        drawn.push({
          origin: origin,
          along: d3.geoInterpolate(from, home),
          // Spread the starting points, or every pulse leaves at the same
          // instant and the map blinks instead of flowing.
          phase: (index * 0.137) % 1,
          weight: weight
        });
      });
      viewport.appendChild(arcs);

      // --- origin cities ----------------------------------------------------
      var dots = svgEl("g", {});
      origins.forEach(function (origin) {
        var weight = originWeight(eventsOf(origin));
        var r = 2.2 + weight * 4.3;
        var dot = svgEl("circle", {
          class: "origin",
          r: r.toFixed(2),
          "fill-opacity": (0.62 + weight * 0.38).toFixed(2)
        });
        zoomables.push({ node: dot, r: r });
        dotNodes.push({ node: dot, coords: [origin.lon, origin.lat] });
        var key = originKey(origin);
        if (mapIndex[key]) { mapIndex[key].dot = dot; }
        else { mapIndex[key] = { arc: null, dot: dot, iso: (origin.iso2 || origin.country_iso || "") }; }
        var lines = [
          origin.city + ", " + countryName(origin),
          num(eventsOf(origin)) + (origin.attackers != null
            ? t("eventsAddresses") + num(origin.attackers) + t("addresses") : "")
        ];
        dot.addEventListener("mousemove", function (event) { showTip(box.frame, event, lines); });
        dot.addEventListener("mouseleave", hideTip);
        // A click drills into this origin: its line and dot light, the rest
        // recede, and the cities list marks the same row.
        dot.addEventListener("click", function (event) { event.stopPropagation(); focusOrigin(key); });
        dot.style.cursor = "pointer";
        dots.appendChild(dot);
      });
      viewport.appendChild(dots);

      // --- the sensor -------------------------------------------------------
      // Two nested groups: the outer one is moved by the rotation, the inner
      // one is counter scaled by the zoom, and neither fights the other for
      // the transform attribute.
      var place = svgEl("g", {});
      var marker = svgEl("g", {});
      marker.appendChild(svgEl("circle", { class: "home-glow", cx: 0, cy: 0, r: 13 }));
      marker.appendChild(svgEl("circle", { class: "home-ring", cx: 0, cy: 0, r: 8 }));

      // A house, drawn rather than an emoji: an emoji renders as a different
      // picture on every platform and some of them have no colour at all.
      var house = svgEl("path", {
        class: "home-icon",
        d: "M-4.5,0.4L0,-4.2L4.5,0.4L3.1,0.4L3.1,4.2L1.1,4.2L1.1,1.2L-1.1,1.2L-1.1,4.2L-3.1,4.2L-3.1,0.4Z"
      });
      var homeLines = [
        t("sensorHere"),
        [sensor.city, sensor.country].filter(Boolean).join(", "),
        num(data.totals && data.totals.events) + t("eventsReceived")
      ].filter(Boolean);
      house.addEventListener("mousemove", function (event) { showTip(box.frame, event, homeLines); });
      house.addEventListener("mouseleave", hideTip);
      marker.appendChild(house);
      place.appendChild(marker);
      viewport.appendChild(place);
      zoomables.push({ node: marker, cx: 0, cy: 0 });
      homeNode = place;
    }

    // --- pulses travelling in -------------------------------------------
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var pulseNodes = [];
    if (!reduced && drawn.length) {
      var pulses = svgEl("g", {});
      pulseNodes = drawn.map(function (arc) {
        var pulseRadius = 1 + arc.weight * 1.8;
        var dot = svgEl("circle", { class: "pulse-dot", r: pulseRadius.toFixed(2), cx: -10, cy: -10 });
        zoomables.push({ node: dot, r: pulseRadius });
        pulses.appendChild(dot);
        return dot;
      });
      viewport.appendChild(pulses);
    }

    // --- one redraw, for every rotation ----------------------------------
    function draw() {
      projection.rotate(globe.rotate);
      sphere.setAttribute("d", path({ type: "Sphere" }) || "");
      graticule.setAttribute("d", path(grid) || "");
      lands.forEach(function (item) {
        item.node.setAttribute("d", path(item.feature) || "");
      });
      arcNodes.forEach(function (item) {
        item.node.setAttribute("d", home ? (arcBetween(path, item.from, home) || "") : "");
      });
      dotNodes.forEach(function (item) {
        var xy = projection(item.coords);
        var show = xy && front(item.coords);
        item.node.style.display = show ? "" : "none";
        if (show) {
          item.node.setAttribute("cx", xy[0].toFixed(1));
          item.node.setAttribute("cy", xy[1].toFixed(1));
        }
      });
      if (homeNode && home) {
        var hxy = projection(home);
        var show = hxy && front(home);
        homeNode.style.display = show ? "" : "none";
        if (show) {
          homeNode.setAttribute("transform",
            "translate(" + hxy[0].toFixed(1) + "," + hxy[1].toFixed(1) + ")");
        }
      }
    }
    globe.draw = draw;
    draw();

    // --- the loop: the spin, and the pulses along the lines ---------------
    if (!reduced) {
      var previous = null;
      var sinceDraw = 0;
      var travel = 5200; // milliseconds for one trip, slow enough to follow
      var elapsed = 0;

      function tick(now) {
        if (previous === null) { previous = now; }
        var dt = Math.min(100, now - previous);
        previous = now;

        // The spin stops the moment anyone touches the globe, and comes back
        // a few seconds after they stop, so a page left open keeps moving
        // without fighting the hand that is holding it.
        if (!globe.spin && Date.now() - globe.lastInput > SPIN_RESUME_MS) { globe.spin = true; }
        if (globe.spin) {
          globe.rotate[0] = (globe.rotate[0] + SPIN_PER_SECOND * dt / 1000) % 360;
          sinceDraw += dt;
          // Redrawing 170 outlines sixty times a second is wasted work for a
          // three degree a second drift. Twenty five frames reads as smooth.
          if (sinceDraw >= 40) { sinceDraw = 0; draw(); }
        }

        if (pulseNodes.length) {
          elapsed += dt;
          var base = elapsed / travel;
          drawn.forEach(function (arc, index) {
            var k = (base + arc.phase) % 1;
            var at = arc.along(k);
            var node = pulseNodes[index];
            var xy = front(at) ? projection(at) : null;
            if (!xy) { node.setAttribute("opacity", "0"); return; }
            node.setAttribute("cx", xy[0].toFixed(1));
            node.setAttribute("cy", xy[1].toFixed(1));
            // Fade in on departure and out on arrival, so a dot never pops.
            node.setAttribute("opacity", (Math.sin(k * Math.PI) * 0.9).toFixed(2));
          });
        }
        animation = requestAnimationFrame(tick);
      }
      animation = requestAnimationFrame(tick);
    }

    el("ramp").style.background = "linear-gradient(to right, " +
      shade(0) + ", " + shade(0.5) + ", " + shade(1) + ")";

    // A redraw must not throw the visitor back out to the whole world: the
    // data reloads on a schedule and the window resizes while they read.
    applyView();
  }

  /* The ocean lit from the top left and a thin halo outside the limb. Without
     them the globe is a circle with countries printed on it. */
  function globeDefs() {
    var defs = svgEl("defs", {});
    function gradient(id, stops, attrs) {
      attrs.id = id;
      var node = svgEl("radialGradient", attrs);
      stops.forEach(function (stop) {
        node.appendChild(svgEl("stop", {
          offset: stop[0], "stop-color": stop[1], "stop-opacity": stop[2]
        }));
      });
      defs.appendChild(node);
    }
    var air = token("--ocean-air", "#4fd2c2");
    gradient("globe-ocean", [
      ["0%", token("--ocean-lit", "#18283f"), "1"],
      ["58%", token("--ocean-mid", "#0d1420"), "1"],
      ["100%", token("--ocean-deep", "#060a11"), "1"]
    ], { cx: "34%", cy: "26%", r: "82%" });
    gradient("globe-air", [
      ["76%", air, "0"],
      ["93%", air, "0.13"],
      ["100%", air, "0"]
    ], { cx: "50%", cy: "50%", r: "50%" });
    return defs;
  }

  /* ---------- techniques and feed ---------- */

  function renderTechniques(rows, data) {
    var holder = el("techniques");
    holder.textContent = "";
    var note = el("techniques-note");
    if (note) { note.hidden = true; }
    if (!rows || !rows.length) {
      el("tech-section").hidden = true;
      return;
    }
    el("tech-section").hidden = false;
    // Logarithmic, for the reason the globe's shading is: the busiest
    // technique here outweighs the quietest by three orders of magnitude, and
    // a linear bar would leave seven of the eight cards blank.
    var top = rows.reduce(function (max, row) { return Math.max(max, row.events || 0); }, 0) || 1;
    var span = Math.log1p(top) || 1;

    rows.forEach(function (row) {
      var card = document.createElement("div");
      card.className = "tech";
      var id = document.createElement("div");
      id.className = "id";
      id.textContent = row.id;
      var name = document.createElement("div");
      name.className = "nm";
      name.textContent = row.name;
      var count = document.createElement("div");
      count.className = "ct";
      count.textContent = num(row.events) + t("events");
      card.appendChild(id);
      card.appendChild(name);
      card.appendChild(count);

      var weight = document.createElement("div");
      weight.className = "weight";
      var fill = document.createElement("i");
      fill.style.width =
        Math.max(3, Math.min(100, (Math.log1p(row.events || 0) / span) * 100)).toFixed(1) + "%";
      weight.appendChild(fill);
      card.appendChild(weight);

      holder.appendChild(card);
    });

    /* The techniques cover only the events a rule matched. The rest are not
       commands at all, login attempts, session starts and ends, so they
       have no technique to show. The count comes from the export when it
       sends it; an older snapshot without the field simply shows no note
       rather than a figure this page made up. */
    var totals = (data && data.totals) || {};
    var classified = typeof totals.classified_events === "number" ? totals.classified_events : null;
    var total = totals.events || 0;
    if (note && classified !== null && total > classified) {
      note.textContent = t("techUnclassified")
        .replace("{classified}", num(classified))
        .replace("{total}", num(total))
        .replace("{unclassified}", num(total - classified));
      note.hidden = false;
    }
  }

  function describe(event) {
    var what = document.createElement("span");
    what.className = "what";

    // A command from either shell, SSH or Telnet, reads as "ran <command>".
    // Only the login attempts read as "tried <user> / <pass>".
    if (event.kind === "ssh.command" || event.kind === "telnet.command") {
      what.appendChild(text(document.createElement("b"), t("ran")));
      what.appendChild(document.createTextNode(event.command || ""));
    } else {
      what.appendChild(text(document.createElement("b"), t("tried")));
      what.appendChild(document.createTextNode((event.username || t("empty")) + " / "));
      var password = document.createElement("span");
      password.className = "pw";
      password.textContent = event.password || t("empty");
      what.appendChild(password);
    }
    return what;
  }

  /* The service an event belongs to, from its event_type: ssh.command is ssh,
     telnet.auth_attempt is telnet, http.login_attempt is http. The filter
     chips and the feed rows both read this. */
  function serviceOf(event) {
    var kind = event.kind || "";
    var dot = kind.indexOf(".");
    return dot > 0 ? kind.slice(0, dot) : "";
  }

  /* A stable key for one feed event, so the live refresh can tell an attempt
     it has already shown from a genuinely new one. */
  function feedKey(event) {
    return (event.at || "") + "|" + (event.ip || "") + "|" + (event.kind || "") + "|"
      + (event.username || "") + "|" + (event.password || "") + "|" + (event.command || "");
  }

  /* The keys for a whole snapshot, aligned with the rows. Two identical
     attempts in the same millisecond share a feedKey, so each repeat gets its
     occurrence number as well. The count runs from the oldest row: the window
     drops rows from that end, which only renumbers repeats already seen, and
     new rows arrive at the other end with numbers nobody has seen yet. */
  function feedKeys(rows) {
    var keys = new Array(rows.length);
    var counts = {};
    for (var i = rows.length - 1; i >= 0; i -= 1) {
      var base = feedKey(rows[i]);
      var n = counts[base] || 0;
      counts[base] = n + 1;
      keys[i] = base + "#" + n;
    }
    return keys;
  }

  var feedState = { filter: "all", seen: {} };

  function buildFeedRow(event, isNew) {
    var line = document.createElement("div");
    line.className = "ev" + (isNew ? " is-new" : "");
    line.dataset.service = serviceOf(event);
    line.dataset.ip = event.ip || "";
    line.dataset.country = event.country || "";
    // What the row says, without when it said it: two rows with the same
    // signature next to each other fold into one (see foldFeedRuns).
    line.dataset.sig = [event.ip || "", event.kind || "", event.username || "",
      event.password || "", event.command || ""].join("|");

    var when = document.createElement("span");
    when.className = "t";
    /* Day and minute on one line, with the full timestamp on hover. The zone
       is named once, in the section heading, rather than on every row. */
    var at = new Date(event.at || "");
    if (!isNaN(at.getTime())) {
      when.textContent = pad2(at.getUTCDate()) + " " + monthShort(at) + " " +
        pad2(at.getUTCHours()) + ":" + pad2(at.getUTCMinutes());
      when.title = formatStamp(event.at);
    } else {
      when.textContent = event.at ? event.at.slice(11, 19) : "";
    }
    line.appendChild(when);

    var who = document.createElement("span");
    who.className = "who";
    who.textContent = event.ip + (event.country ? " " + event.country : "");
    line.appendChild(who);

    line.appendChild(describe(event));

    var times = document.createElement("span");
    times.className = "times";
    line.appendChild(times);
    return line;
  }

  function renderFeed(rows, markNew) {
    var holder = el("feed");
    holder.textContent = "";
    if (!rows || !rows.length) {
      el("feed-section").hidden = true;
      return;
    }
    el("feed-section").hidden = false;
    feedState.seen = {};
    var keys = feedKeys(rows);
    rows.forEach(function (event, index) {
      feedState.seen[keys[index]] = true;
      holder.appendChild(buildFeedRow(event, !!markNew));
    });
    renderChips(rows);
    applyFeedFilter();
  }

  /* ---------- service filter ---------- */

  function renderChips(rows) {
    var counts = { all: rows.length, ssh: 0, telnet: 0, http: 0 };
    rows.forEach(function (event) {
      var service = serviceOf(event);
      if (counts[service] !== undefined) { counts[service] += 1; }
    });

    var order = [
      { key: "all", label: t("chipAll") },
      { key: "ssh", label: t("svcSsh") },
      { key: "telnet", label: t("svcTelnet") },
      { key: "http", label: t("svcHttp") }
    ];
    var holder = el("service-chips");
    holder.textContent = "";
    order.forEach(function (item) {
      // A service with nothing in the current feed, other than "all", is left
      // out rather than shown as a dead zero.
      if (item.key !== "all" && counts[item.key] === 0) { return; }
      var chip = document.createElement("button");
      chip.type = "button";
      chip.className = "chip";
      chip.dataset.service = item.key;
      chip.setAttribute("aria-pressed", feedState.filter === item.key ? "true" : "false");
      chip.appendChild(document.createTextNode(item.label));
      var count = document.createElement("span");
      count.className = "c";
      count.textContent = counts[item.key];
      chip.appendChild(count);
      chip.addEventListener("click", function () {
        feedState.filter = item.key;
        applyFeedFilter();
        renderChips(rows);
      });
      holder.appendChild(chip);
    });
  }

  function applyFeedFilter() {
    var filter = feedState.filter;
    var shown = 0;
    el("feed").querySelectorAll(".ev").forEach(function (row) {
      var visible = filter === "all" || row.dataset.service === filter;
      row.hidden = !visible;
      if (visible) { shown += 1; }
    });
    foldFeedRuns();
    markFeedRepeats();
    return shown;
  }

  /* One bot sends the same line twenty times in a second, and the feed was
     twenty identical rows. A run of rows that say the same thing folds into
     its newest row with a count. It runs over what is on screen, so a filter
     regroups the runs, and folded rows keep their place in the DOM for the
     live refresh and the address search. */
  function foldFeedRuns() {
    var leader = null;
    var count = 0;
    function close() {
      if (!leader) { return; }
      var times = leader.querySelector(".times");
      if (times) {
        times.textContent = count > 1 ? "\u00d7 " + count : "";
        times.title = count > 1 ? t("foldedTitle").replace("{n}", count) : "";
      }
    }
    el("feed").querySelectorAll(".ev").forEach(function (row) {
      if (row.hidden) { delete row.dataset.folded; return; }
      if (leader && row.dataset.sig === leader.dataset.sig) {
        row.dataset.folded = "1";
        count += 1;
        return;
      }
      close();
      delete row.dataset.folded;
      leader = row;
      count = 1;
    });
    close();
  }

  // Runs over what is actually on screen, so filtering to one service
  // regroups the runs rather than leaving gaps where a hidden row was.
  function markFeedRepeats() {
    var previous = "";
    el("feed").querySelectorAll(".ev").forEach(function (row) {
      if (row.hidden || row.dataset.folded === "1") {
        delete row.dataset.repeat;
        return;
      }
      var address = row.dataset.ip || "";
      if (address && address === previous) {
        row.dataset.repeat = "1";
      } else {
        delete row.dataset.repeat;
      }
      previous = address;
    });
  }


  /* ---------- session replay ---------- */

  /* Captured sessions, replayed at the rhythm they were typed. The gaps are
     the attacker's own since_prev_ms, which is the field the classifier reads
     to tell a bot from a human: a bot fires commands milliseconds apart, a
     person pauses to think. Clamped so a dropper that paused five minutes
     does not stall the panel, and floored so a burst still reads. */

  var replay = { timer: null, playing: false, sessions: [], index: 0, session: null, step: 0, key: "",
                 lastLine: null, lastCommand: "", lastCount: 0 };

  /* A bot loops one line hundreds of times, and a terminal full of the same
     line says less than the line once with a count. A command equal to the
     one before it bumps that line's counter instead of printing again. */
  function replayFoldInto(command) {
    if (!replay.lastLine || command !== replay.lastCommand) { return false; }
    replay.lastCount += 1;
    var times = replay.lastLine.querySelector(".rtimes");
    if (!times) {
      times = document.createElement("span");
      times.className = "rtimes";
      replay.lastLine.appendChild(times);
    }
    times.textContent = " \u00d7 " + replay.lastCount;
    return true;
  }

  function replayRemember(line, command) {
    replay.lastLine = line;
    replay.lastCommand = command;
    replay.lastCount = 1;
  }

  function replayForget() {
    replay.lastLine = null;
    replay.lastCommand = "";
    replay.lastCount = 0;
  }

  function replayClear() {
    if (replay.timer) { clearTimeout(replay.timer); replay.timer = null; }
  }

  /* The export ships a list. A live.json written before it did carries one
     session under its own key, and the page can reach a visitor an hour before
     the next export runs, so both shapes are read. The list is sorted here
     as well as in the export: oldest first, whatever order the file arrived
     in, so the picker reads as a timeline rather than a shuffle. */
  function replaySessionsOf(data) {
    var list;
    if (data.sessions && data.sessions.length) { list = data.sessions.slice(); }
    else { list = data.session ? [data.session] : []; }
    list.sort(function (a, b) {
      return Date.parse(a.started_at || "") - Date.parse(b.started_at || "");
    });
    return list;
  }

  /* The prompt the honeypot actually printed. BusyBox ash shows the working
     directory and a bare #, with none of bash's user@host: that difference is
     exactly what the bots fingerprint a device by, so the replay of a Telnet
     session should not show an Ubuntu prompt. Both hostnames are fabricated
     and already in config/ in this repository. */
  function replayPrompt(session) {
    var ps = document.createElement("span");
    ps.className = "rps";
    var path = document.createElement("span");
    path.className = "rpath";
    var sig = document.createElement("span");
    sig.className = "rsig";
    if (session && session.service === "telnet") {
      path.textContent = "/";
      sig.textContent = " # ";
      ps.appendChild(path);
      ps.appendChild(sig);
      return ps;
    }
    ps.appendChild(document.createTextNode("root@srv-web-03"));
    path.textContent = ":~";
    sig.textContent = "# ";
    ps.appendChild(path);
    ps.appendChild(sig);
    return ps;
  }

  function replayWindowTitle(session) {
    return session && session.service === "telnet"
      ? "ash - root@router: /"
      : "bash - root@srv-web-03: ~";
  }

  // A session is only worth a panel if it reads as an attack. The export
  // already refuses anything under four commands; this is the page's own side
  // of that guard, for a live.json written by an older export.
  function replayUsable(sessions) {
    return (sessions || []).filter(function (item) {
      return item && item.commands && item.commands.length >= 4;
    });
  }

  // What the panel is showing, as one string. The live refresh runs every
  // ninety seconds and a language switch redraws everything; neither should
  // restart a replay the visitor is in the middle of watching, so an
  // unchanged list only has its labels redrawn.
  function replayKey(sessions) {
    return sessions.map(function (item) {
      return [item.service || "", item.ip || "", item.started_at || "", item.commands.length].join("|");
    }).join(",");
  }

  function renderReplay(sessions) {
    var section = el("replay-section");
    var usable = replayUsable(sessions);

    if (!usable.length) {
      replayClear();
      replay.playing = false;
      replay.session = null;
      replay.sessions = [];
      replay.key = "";
      section.hidden = true;
      return;
    }
    section.hidden = false;
    replay.sessions = usable;

    // Bound once: this function runs again on a language switch and on the
    // hourly refresh, and a listener added each time would fire many times
    // per click.
    if (section.dataset.bound !== "1") {
      section.dataset.bound = "1";
      el("replay-toggle").addEventListener("click", replayToggle);
      el("replay-restart").addEventListener("click", function () { replayStart(true); });
    }

    var key = replayKey(usable);
    if (key === replay.key && replay.session) {
      renderReplayPicker();
      renderReplayLabels();
      return;
    }
    replay.key = key;
    if (replay.index >= usable.length) { replay.index = 0; }
    replaySelect(replay.index);
  }

  function renderReplayPicker() {
    var holder = el("replay-picker");
    holder.textContent = "";

    // One session needs no picker; the panel already is that session.
    if (replay.sessions.length < 2) { holder.hidden = true; return; }
    holder.hidden = false;

    var label = document.createElement("span");
    label.className = "lbl";
    label.textContent = t("replayPick");
    holder.appendChild(label);

    replay.sessions.forEach(function (session, index) {
      var tab = document.createElement("button");
      tab.type = "button";
      tab.className = "replay-tab";
      tab.setAttribute("aria-pressed", index === replay.index ? "true" : "false");

      var who = document.createElement("span");
      who.textContent = session.country || session.ip || "?";
      tab.appendChild(who);

      var service = document.createElement("span");
      service.className = "svc";
      service.textContent = session.service === "telnet" ? t("svcTelnet") : t("svcSsh");
      tab.appendChild(service);

      var count = document.createElement("span");
      count.className = "n";
      count.textContent = session.commands.length;
      tab.appendChild(count);

      // Two bots can share a country, a service and a length; the day and
      // the hour are what tell their tabs apart.
      var when = document.createElement("span");
      when.className = "d";
      when.textContent = formatShortDayTime(session.started_at);
      tab.appendChild(when);

      tab.addEventListener("click", function () { replaySelect(index); });
      holder.appendChild(tab);
    });
  }

  // The title bar, the status line and the progress bar, for whatever session
  // is loaded. Separate from the playback so a language switch can redraw the
  // words without touching what is on screen.
  function renderReplayLabels() {
    var session = replay.session;
    if (!session) { return; }
    el("replay-title").textContent = replayWindowTitle(session);

    var parts = [];
    if (session.country) { parts.push(session.country); }
    if (session.ip && session.ip !== "unknown") { parts.push(session.ip); }
    if (session.started_at) { parts.push(formatShortDayTime(session.started_at)); }
    el("replay-where").textContent = t("replayFrom") + (parts.join(" \u00b7 ") || "?");

    var total = session.commands.length;
    var done = Math.min(replay.step, total);
    el("replay-count").textContent = done + t("replayOf") + total + t("replayCommands");
    el("replay-progress").style.width = total ? (done / total) * 100 + "%" : "0";
  }

  function replaySelect(index) {
    replayClear();
    replay.index = index;
    replay.session = replay.sessions[index];
    replay.step = 0;
    replayForget();
    el("replay-screen").textContent = "";
    renderReplayPicker();
    renderReplayLabels();
    el("replay-toggle").hidden = false;

    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      replayShowAll();
    } else {
      replayStart(true);
    }
  }

  // Everything at once, no animation: the whole point of reduced motion.
  function replayShowAll() {
    var screen = el("replay-screen");
    screen.textContent = "";
    replayForget();
    replay.session.commands.forEach(function (entry) {
      if (replayFoldInto(entry.command)) { return; }
      var line = document.createElement("div");
      line.className = "replay-line";
      line.appendChild(replayPrompt(replay.session));
      var cmd = document.createElement("span");
      cmd.className = "rcmd";
      cmd.textContent = entry.command;
      line.appendChild(cmd);
      screen.appendChild(line);
      replayRemember(line, entry.command);
    });
    replay.step = replay.session.commands.length;
    renderReplayLabels();
    el("replay-toggle").hidden = true;
  }

  function replayStart(fromTop) {
    replayClear();
    if (fromTop) {
      replay.step = 0;
      replayForget();
      el("replay-screen").textContent = "";
      renderReplayLabels();
    }
    replay.playing = true;
    setToggleLabel();
    replayNext();
  }

  function replayToggle() {
    if (!replay.session) { return; }
    if (replay.playing) {
      replay.playing = false;
      replayClear();
      setToggleLabel();
    } else {
      // Finished, so a tap on play restarts from the top.
      replayStart(replay.step >= replay.session.commands.length);
    }
  }

  function setToggleLabel() {
    el("replay-toggle").textContent = replay.playing ? t("replayPause") : t("replayPlay");
  }

  function replayNext() {
    if (!replay.playing) { return; }
    var commands = replay.session.commands;
    if (replay.step >= commands.length) {
      replay.playing = false;
      setToggleLabel();
      return;
    }
    var entry = commands[replay.step];
    // The gap before this command. The first one gets a short fixed lead in
    // rather than the raw zero, so the session does not start mid-keystroke.
    var gap = replay.step === 0 ? 450 : Math.max(220, Math.min(2600, entry.since_prev_ms || 0));
    // A repeat only ticks a counter, so it does not wait a typing gap.
    if (entry.command === replay.lastCommand && replay.lastLine) { gap = 70; }
    replay.timer = setTimeout(function () { replayType(entry); }, gap);
  }

  function replayType(entry) {
    var screen = el("replay-screen");
    if (replayFoldInto(entry.command)) {
      replay.step += 1;
      renderReplayLabels();
      replayNext();
      return;
    }
    var line = document.createElement("div");
    line.className = "replay-line";
    line.appendChild(replayPrompt(replay.session));
    var cmd = document.createElement("span");
    cmd.className = "rcmd";
    line.appendChild(cmd);
    var cursor = document.createElement("span");
    cursor.className = "replay-cursor";
    line.appendChild(cursor);
    screen.appendChild(line);
    screen.scrollTop = screen.scrollHeight;

    var text = entry.command;
    // Typed a token at a time, never a character at a time: a line caught
    // mid-word ("echo [arguments withhel") reads as a broken command, while
    // a line that grows word by word always reads as a command in progress.
    var tokens = text.split(/(\s+)/).filter(function (part) { return part !== ""; });
    var i = 0;
    function tick() {
      if (!replay.playing) { return; }
      if (i < tokens.length) {
        cmd.textContent += tokens[i];
        i += 1;
        screen.scrollTop = screen.scrollHeight;
        // A little jitter around 90ms reads as hands, not a ticker.
        replay.timer = setTimeout(tick, 55 + Math.random() * 70);
      } else {
        line.removeChild(cursor);
        replayRemember(line, entry.command);
        replay.step += 1;
        renderReplayLabels();
        replayNext();
      }
    }
    tick();
  }

  /* ---------- empty state ---------- */

  /* The box a section shows in place of data. With no title it is the short
     "nothing yet" line a single empty list gets; with one it is the full
     notice the whole page gets when the snapshot holds nothing. */
  function emptyBox(titleKey, bodyKey) {
    var box = document.createElement("div");
    box.className = "empty";
    if (titleKey) {
      var title = document.createElement("strong");
      title.textContent = t(titleKey);
      box.appendChild(title);
    }
    var body = document.createElement("span");
    body.textContent = t(bodyKey);
    box.appendChild(body);
    return box;
  }

  function clearEmptyBoxes(holder) {
    if (!holder) { return; }
    holder.querySelectorAll(":scope > .empty").forEach(function (box) { box.remove(); });
  }

  /* Every section that draws from the snapshot says so when it has nothing,
     rather than leaving a heading over a blank holder. */
  function renderEmpty() {
    var bodyKey = state.unavailable ? "unavailableBody" : "emptyBody";
    ["countries", "cities", "usernames", "pairs", "intent"].forEach(function (id) {
      var holder = el(id);
      if (!holder) { return; }
      holder.textContent = "";
      holder.appendChild(emptyBox("emptyTitle", bodyKey));
    });
    renderTreemap([]);
    renderPlaybook([]);
    renderReplay([]);
    var timeline = el("timeline");
    if (timeline) { timeline.hidden = true; }
    el("tech-section").hidden = true;
    el("feed-section").hidden = true;
  }

  /* ---------- boot ---------- */

  /* How long the sensor has been online, from its first recorded event. The
     figure "15 attackers" means little without the window it was gathered in;
     a sensor that has been public three days and a sensor public three months
     are different claims, and this line is which one it is. */
  function renderUptime(since, exact) {
    var holder = el("uptime");
    if (!since) { holder.textContent = ""; return; }
    var start = new Date(since);
    if (isNaN(start.getTime())) { holder.textContent = ""; return; }
    var days = Math.floor((Date.now() - start.getTime()) / 86400000);
    if (days <= 0) {
      holder.textContent = t("collectingToday");
    } else {
      /* Without an operator-recorded start, collecting_since is the
         earliest retained event: a lower bound, and the page says so. */
      holder.textContent = t(exact ? "collectingFor" : "collectingForAtLeast") +
        (days === 1 ? t("dayOne") : days + t("dayMany"));
    }
  }

  /* ---------- timeline ---------- */

  /* Which series to draw. A sensor public for two days inside a thirty day
     chart is twenty eight empty columns and one bar jammed against the right
     edge, which reads as a chart that failed rather than a sensor that is
     young. While there are too few days to be worth a column each, the hours
     are drawn instead, and the chart grows into the daily one by itself. */
  function timelineSeries(data) {
    var daily = (data && data.daily) || [];
    var hourly = (data && data.hourly) || [];
    var busyDays = daily.filter(function (day) { return (day.count || 0) > 0; }).length;

    if (busyDays < 5 && hourly.length >= 6) {
      return { rows: hourly, hours: true };
    }
    // Nothing before the first day that saw anything: those days are not
    // quiet, they are days the sensor did not exist for.
    var first = 0;
    while (first < daily.length && !(daily[first].count > 0)) { first += 1; }
    return { rows: daily.slice(first), hours: false };
  }

  function renderTimeline(data) {
    var holder = el("timeline");
    var svg = el("timeline-svg");
    var chosen = timelineSeries(data);
    var daily = chosen.rows;
    if (!daily || daily.length < 2) { holder.hidden = true; return; }
    holder.hidden = false;
    svg.textContent = "";

    var width = Math.max(280, holder.clientWidth || 600);
    // Room above the bars for the peak value, and below the baseline for the
    // dates: bars alone, with no axis and no numbers, do not say when the
    // spike was or how big it is. The stylesheet fixes the svg height, so
    // the taller box is set here, where the drawing lives.
    var height = 68;
    var topPad = 12;
    var baseline = 50;
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.style.height = height + "px";
    var top = daily.reduce(function (max, day) { return Math.max(max, day.count || 0); }, 0) || 1;
    var slot = width / daily.length;
    var barWidth = Math.max(1, slot - 2);

    // The peak value, so the tallest bar has a number on it.
    var peak = svgEl("text", {
      x: "0", y: (topPad - 3).toFixed(1),
      fill: token("--ink-faint", "#5e6e86"), "font-size": "9",
      "font-family": "inherit"
    });
    peak.textContent = num(top);
    svg.appendChild(peak);

    // A baseline across the whole window. A sensor that has been public for
    // two days inside a thirty day chart is mostly empty, and twenty eight
    // one pixel stubs read as a broken chart; a track with bars standing on
    // it reads as a day that has not happened yet, which is the truth.
    svg.appendChild(svgEl("rect", {
      class: "track",
      x: "0",
      y: (baseline - 1).toFixed(1),
      width: width.toFixed(1),
      height: "1"
    }));

    // Dates under the axis: first, middle and last, plus every day that saw
    // nothing, so a hole in the data is labelled rather than blank.
    var labelled = {};
    function axisLabel(index, anchor) {
      var day = daily[index];
      if (!day || labelled[index]) { return; }
      labelled[index] = true;
      var at = new Date(day.at || "");
      var label = svgEl("text", {
        x: (index * slot + (anchor === "middle" ? slot / 2 : anchor === "end" ? slot - 1 : 1)).toFixed(1),
        y: (height - 4).toFixed(1),
        fill: token("--ink-faint", "#5e6e86"), "font-size": "9",
        "text-anchor": anchor, "font-family": "inherit"
      });
      label.textContent = isNaN(at.getTime())
        ? (day.at || "").slice(0, 10)
        : pad2(at.getUTCDate()) + " " + monthShort(at);
      svg.appendChild(label);
    }
    axisLabel(0, "start");
    axisLabel(Math.floor((daily.length - 1) / 2), "middle");
    axisLabel(daily.length - 1, "end");
    daily.forEach(function (day, index) {
      if ((day.count || 0) === 0) { axisLabel(index, "middle"); }
    });

    daily.forEach(function (day, index) {
      var count = day.count || 0;
      var date = (day.at || "").slice(0, 10);

      // Square root, so a quiet day is still a visible sliver next to the one
      // persistent brute forcer's spike rather than a flat line.
      var rect = null;
      if (count > 0) {
        var h = Math.max(2, Math.sqrt(count / top) * (baseline - topPad - 2));
        rect = svgEl("rect", {
          // The still-filling bucket is drawn fainter: it is a partial
          // count, and a solid bar read as a quiet day.
          class: day.partial ? "bar partial" : "bar",
          x: (index * slot).toFixed(1),
          y: (baseline - h).toFixed(1),
          width: barWidth.toFixed(1),
          height: h.toFixed(1)
        });
        svg.appendChild(rect);
      } else {
        // A day with no events still happened: a two pixel stub on the
        // baseline, in the faint colour, with its date labelled below and
        // its zero in the tooltip, instead of a gap that reads as missing
        // data. Days before the sensor existed are cut by timelineSeries,
        // so a zero here really means a quiet day. No "bar" class: the
        // stylesheet paints bars amber, and this stub is deliberately faint.
        rect = svgEl("rect", {
          x: (index * slot).toFixed(1),
          y: (baseline - 2).toFixed(1),
          width: barWidth.toFixed(1),
          height: "2",
          fill: token("--ink-faint", "#5e6e86"),
          opacity: "0.55"
        });
        svg.appendChild(rect);
      }

      // A transparent column over every day, so the pointer finds the quiet
      // ones too and the caption can say a day had nothing.
      var hit = svgEl("rect", {
        class: "hit",
        x: (index * slot).toFixed(1),
        y: "0",
        width: slot.toFixed(1),
        height: String(baseline)
      });
      // The value as a tooltip, for a reader who cannot hover the caption
      // into place, and for touch, where there is no hover at all.
      var tip = svgEl("title", {});
      tip.textContent = (chosen.hours
        ? num(count) + t("timelineAt") + (day.at || "").slice(11, 16) + ", " + date
        : num(count) + t("timelineDay") + date) + (day.partial ? t("timelinePartial") : "");
      hit.appendChild(tip);
      hit.addEventListener("mouseenter", function () {
        el("timeline-caption").textContent = (chosen.hours
          ? num(count) + t("timelineAt") + (day.at || "").slice(11, 16) + ", " + date
          : num(count) + t("timelineDay") + date) + (day.partial ? t("timelinePartial") : "");
        if (rect) { rect.classList.add("on"); }
      });
      hit.addEventListener("mouseleave", function () {
        if (rect) { rect.classList.remove("on"); }
        el("timeline-caption").textContent = timelineLabel(chosen);
      });
      svg.appendChild(hit);
    });
    el("timeline-caption").textContent = timelineLabel(chosen);
  }

  function timelineLabel(chosen) {
    if (chosen.hours) { return t("timelineCaptionHours"); }
    return chosen.rows.length >= 28 ? t("timelineCaption") : t("timelineCaptionSince");
  }

  /* ---------- map focus (drill-down) ---------- */

  // Filled by renderMap: a city key to its arc and dot, so a click anywhere
  // the city appears can light the same geometry.
  var mapIndex = {};
  var focusKey = null;

  function originKey(origin) {
    return (origin.city || "") + "|" + (origin.iso2 || origin.country_iso || "");
  }

  function clearFocus() {
    focusKey = null;
    var svg = el("map");
    if (svg) { svg.classList.remove("focused"); }
    Object.keys(mapIndex).forEach(function (key) {
      var entry = mapIndex[key];
      if (entry.arc) { entry.arc.classList.remove("lit"); }
      if (entry.dot) { entry.dot.classList.remove("lit"); }
    });
    el("cities").querySelectorAll(".row").forEach(function (row) { row.classList.remove("lit"); });
  }

  function focusOrigin(key) {
    if (focusKey === key) { clearFocus(); return; }
    clearFocus();
    focusKey = key;
    var svg = el("map");
    if (svg) { svg.classList.add("focused"); }
    var entry = mapIndex[key];
    if (entry) {
      if (entry.arc) { entry.arc.classList.add("lit"); }
      if (entry.dot) { entry.dot.classList.add("lit"); }
    }
    el("cities").querySelectorAll(".row").forEach(function (row) {
      row.classList.toggle("lit", row.dataset.key === key);
    });
  }

  /* ---------- find yourself ---------- */

  function normaliseIp(raw) {
    var value = (raw || "").trim();
    var masked = value.replace(/\.(x|\*|0)$/i, "");
    var parts = masked.split(".");
    if (parts.length < 3 || parts.length > 4) { return null; }
    for (var i = 0; i < parts.length; i += 1) {
      if (!/^\d{1,3}$/.test(parts[i]) || Number(parts[i]) > 255) { return null; }
    }
    // Match on the masked /24, which is how addresses appear on the page.
    return parts.slice(0, 3).join(".");
  }

  function findMe() {
    var note = el("finder-note");
    note.className = "finder-note";
    var prefix = normaliseIp(el("finder-input").value);
    if (!prefix) { note.classList.add("miss"); note.textContent = t("finderBad"); return; }

    var hits = 0;
    var countries = {};
    el("feed").querySelectorAll(".ev").forEach(function (row) {
      var match = (row.dataset.ip || "").indexOf(prefix) === 0;
      row.classList.toggle("is-match", match);
      if (match) { hits += 1; countries[row.dataset.country] = true; }
    });

    // The feed knows the address, the map knows the city: light every origin
    // in a country the matched attempts came from, so the search reaches the
    // map too.
    Object.keys(mapIndex).forEach(function (key) {
      var entry = mapIndex[key];
      if (entry.dot) { entry.dot.classList.toggle("found", hits > 0 && !!countries[entry.iso]); }
    });

    if (hits > 0) {
      note.classList.add("hit");
      note.textContent = t("finderHit") + hits + t("finderHitMap");
      el("feed-section").scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
    } else {
      note.classList.add("miss");
      note.textContent = t("finderMiss");
    }
  }

  /* ---------- live refresh ---------- */

  var liveTimer = null;

  function sameData(a, b) {
    if (!a || !b) { return false; }
    return JSON.stringify(withoutStamp(a)) === JSON.stringify(withoutStamp(b));
  }
  function withoutStamp(data) {
    var copy = {};
    Object.keys(data).forEach(function (key) { if (key !== "generated_at") { copy[key] = data[key]; } });
    return copy;
  }

  function startLive() {
    if (liveTimer) { return; }
    // Every 90 seconds, and only while the tab is visible: a backgrounded tab
    // refreshing is spent battery and spent requests for a page nobody is
    // looking at.
    liveTimer = setInterval(function () {
      if (document.hidden) { return; }
      renderFreshness(state.data);
      fetch("data/live.json", { cache: "no-store" })
        .then(function (response) {
          if (!response.ok) { throw new Error("live.json " + response.status); }
          return response.json();
        })
        .then(function (fresh) {
          if (!fresh || !fresh.totals) { throw new Error("live.json has no totals"); }
          state.unavailable = false;
          if (!sameData(fresh, state.data)) { applyRefresh(fresh); }
          else { state.data.generated_at = fresh.generated_at; }
          renderFreshness(state.data);
        })
        .catch(function () {
          // Missing, unreadable or malformed. The figures on screen stay, but
          // the status says they can no longer be refreshed, rather than
          // claiming a live sensor behind data the page cannot reach.
          state.unavailable = true;
          renderFreshness(state.data);
        });
    }, 90000);
  }

  /* A refresh that keeps the page the visitor is reading: the counters tick to
     the new figures, genuinely new attempts slide into the top of the feed,
     and the map and timeline redraw. The language choice and the map zoom are
     left alone. */
  function applyRefresh(fresh) {
    var previous = state.data || {};
    state.data = fresh;

    if (fresh.totals) {
      if (statNodes.events) { animateCount(statNodes.events, fresh.totals.events || 0); }
      if (statNodes.attackers) { animateCount(statNodes.attackers, fresh.totals.attackers || 0); }
      if (statNodes.countries) { animateCount(statNodes.countries, fresh.totals.countries || 0); }
      if (statNodes.samples) { animateCount(statNodes.samples, fresh.totals.samples || 0); }
    }

    var holder = el("feed");
    var arrivals = 0;
    var recent = fresh.recent || [];
    var wasEmpty = !previous.totals || !previous.totals.events;
    if (wasEmpty) {
      // Nothing was on screen, so every row is an arrival. Drawn in one pass
      // with the highlight on, rather than inserted and then redrawn without
      // it, which is what erased the highlight before.
      renderFeed(recent, true);
    } else {
      // The export is newest first. Insert from the oldest arrival so the DOM
      // remains newest first after each refresh.
      var keys = feedKeys(recent);
      for (var i = recent.length - 1; i >= 0; i -= 1) {
        if (!feedState.seen[keys[i]]) {
          feedState.seen[keys[i]] = true;
          holder.insertBefore(buildFeedRow(recent[i], true), holder.firstChild);
          arrivals += 1;
        }
      }
      if (arrivals > 0) { el("feed-section").hidden = false; }
    }
    // Keep the feed from growing without bound as the hours pass.
    var rows = holder.querySelectorAll(".ev");
    for (var j = rows.length - 1; j >= 40; j -= 1) { rows[j].remove(); }
    if (arrivals > 0) { renderChips(recent); applyFeedFilter(); }

    renderRankPair(fresh);
    renderTechniques(fresh.techniques, fresh);
    renderTimeline(fresh);
    renderMap();
    renderReplay(replaySessionsOf(fresh));
    renderCaveat();
  }

  function renderFreshness(data) {
    var stamp = Date.parse(data.generated_at || "");
    var valid = Number.isFinite(stamp);
    var delay = Date.now() - stamp;
    /* The cron asks for hourly, but GitHub delivers about three successful
       runs a day, so a snapshot a few hours old is the normal state. Only a
       gap over half a day reads as delayed. */
    var status = state.unavailable ? "statusUnavailable" : !valid ? "statusPending"
      : delay > 12 * 60 * 60 * 1000 ? "statusStale"
      : data.totals.events > 0 ? "statusLive" : "statusCollecting";
    el("status").textContent = t(status);
    var dot = document.querySelector(".pulse");
    if (dot) { dot.classList.toggle("live", status === "statusLive"); }
    el("generated").textContent = valid
      ? t("updated") + formatStamp(data.generated_at) + " \u00b7 " + t("updateCadence")
      : t("statusPending");
  }

  function render() {
    var data = state.data;
    renderCommands(state.host);
    renderStats(data.totals);
    el("window-note").textContent = t("windowPrefix") + (data.window === "30 days" || !data.window ? t("days30") : data.window);

    renderFreshness(data);
    renderUptime(data.collecting_since, data.collecting_since_exact);

    if (!data.totals.events) {
      renderEmpty();
      renderMap();
      renderCaveat();
      return;
    }

    renderRankPair(data);
    renderTechniques(data.techniques, data);
    renderFeed(data.recent);
    renderTimeline(data);
    renderReplay(replaySessionsOf(data));
    renderMap();
    renderCaveat();
  }

  // Shared by the first render and the live refresh. The cities carry a key
  // so a click drills into that origin on the map.
  function renderRankPair(data) {
    renderRank("countries", (data.countries || []).slice(0, 12).map(function (country) {
      return { label: countryName(country), value: eventsOf(country) };
    }));
    renderRank("cities", (data.origins || []).slice(0, 12).map(function (origin) {
      return {
        label: origin.city ? origin.city + ", " + countryName(origin) : countryName(origin),
        value: eventsOf(origin),
        key: originKey(origin)
      };
    }), false, focusOrigin);
    renderRank("usernames", data.usernames);
    renderPairs(data.pairs, data.passwords);
    renderTreemap(data.passwords);
    renderIntent(data.commands);
    renderPlaybook(replaySessionsOf(data));
  }

  /* ---------- what they try ---------- */

  /* The pair, not two lists. A bot sends root and 123456 together, and
     splitting them into a column each threw away the only part anybody
     recognises: the combination that opens their own router. */
  function renderPairs(pairs, passwords) {
    var rows = (pairs || []).map(function (pair) {
      return {
        label: (pair.username || t("empty")) + "  /  " +
               (pair.password || (pair.password_withheld ? t("withheld") : t("empty"))),
        value: pair.tries
      };
    });
    if (!rows.length) {
      // An export written before pairs existed still has the two lists.
      rows = (passwords || []).slice(0, 12).map(function (row) {
        return { label: "?  /  " + row.label, value: row.value };
      });
    }
    renderRank("pairs", rows);
  }

  /* A treemap, because the shape of this data is the point: one brute forcer
     repeating a dozen words looks nothing like a dozen words shared out, and
     a list of twelve rows draws both the same way. Split the rectangle along
     its longer side into two groups of roughly equal weight, recursively: it
     is a handful of lines and it keeps the cells close to square, which is
     what makes the areas comparable by eye. */
  function renderTreemap(rows) {
    var svg = el("pwmap");
    if (!svg) { return; }
    svg.textContent = "";
    // The blank one is not a password, and at four times the next entry it
    // left every other cell too small to label. It is in the pairs list
    // beside it, where it reads as what it is.
    var items = mergeRows(rows || []).filter(function (row) {
      return row.value > 0 && row.label !== "(empty)" && row.label !== t("empty");
    }).slice(0, 12);
    clearEmptyBoxes(svg.parentNode);
    svg.hidden = !items.length;
    if (!items.length) {
      svg.parentNode.appendChild(emptyBox("", "nothingYet"));
      return;
    }

    var width = 400;
    var height = 300;
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);

    // Normalised between the smallest and the largest rather than from zero:
    // from 32 tries to 323 a log ramp off zero only spans its own top forty
    // per cent, and every cell came out the same orange.
    var top = items[0].value || 1;
    var low = items[items.length - 1].value || 0;
    var floor = Math.log1p(low);
    var span = Math.max(0.0001, Math.log1p(top) - floor);
    var shade = mixer(token("--surface-high", "#1a2230"), token("--amber-deep", "#b4651a"));

    function place(list, x, y, w, h) {
      if (!list.length || w <= 0 || h <= 0) { return; }
      if (list.length === 1) { return cell(list[0], x, y, w, h); }

      var total = list.reduce(function (sum, row) { return sum + row.value; }, 0);
      var half = 0;
      var cut = 0;
      // The split that comes closest to half the weight.
      for (var i = 0; i < list.length - 1; i += 1) {
        half += list[i].value;
        cut = i + 1;
        if (half >= total / 2) { break; }
      }
      var share = half / total;
      if (w >= h) {
        place(list.slice(0, cut), x, y, w * share, h);
        place(list.slice(cut), x + w * share, y, w * (1 - share), h);
      } else {
        place(list.slice(0, cut), x, y, w, h * share);
        place(list.slice(cut), x, y + h * share, w, h * (1 - share));
      }
    }

    function cell(row, x, y, w, h) {
      var group = svgEl("g", { class: "cell" });
      group.appendChild(svgEl("rect", {
        x: x.toFixed(1), y: y.toFixed(1),
        width: Math.max(0, w).toFixed(1), height: Math.max(0, h).toFixed(1),
        fill: shade(0.16 + 0.84 * ((Math.log1p(row.value) - floor) / span))
      }));

      // A label only where it fits. A clipped word is worse than none.
      if (w > 46 && h > 20) {
        var label = svgEl("text", {
          x: (x + 6).toFixed(1), y: (y + 16).toFixed(1),
          fill: token("--ink", "#e8edf5"), "font-size": "11"
        });
        label.textContent = row.label.length > Math.floor(w / 7)
          ? row.label.slice(0, Math.max(1, Math.floor(w / 7) - 1)) + "\u2026"
          : row.label;
        group.appendChild(label);
        if (h > 34) {
          var count = svgEl("text", {
            x: (x + 6).toFixed(1), y: (y + 30).toFixed(1),
            fill: token("--ink-faint", "#5e6e86"), "font-size": "10"
          });
          count.textContent = num(row.value);
          group.appendChild(count);
        }
      }

      var caption = svgEl("title", {});
      caption.textContent = row.label + " \u00b7 " + num(row.value) + t("triesSuffix");
      group.appendChild(caption);

      group.addEventListener("click", function () {
        el("guess-input").value = row.label;
        checkGuess();
        el("guess-out").scrollIntoView({ block: "center", behavior: "smooth" });
      });
      svg.appendChild(group);
    }

    place(items, 0, 0, width, height);
  }

  /* The commands under the technique the sensor mapped them to. The grouping
     is its classification, carried on the export, not a second set of rules
     in the browser that could disagree with the daemon. */
  function renderIntent(commands) {
    var holder = el("intent");
    if (!holder) { return; }
    holder.textContent = "";

    var groups = [];
    var byId = {};
    (commands || []).forEach(function (row) {
      var id = row.technique_id || "";
      var key = id || "none";
      if (!byId[key]) {
        byId[key] = { id: id, name: row.technique || t("intentUnmapped"), rows: [], total: 0 };
        groups.push(byId[key]);
      }
      byId[key].rows.push(row);
      byId[key].total += row.value || 0;
    });
    // A withheld command is one label for many different commands, so the
    // same "[command withheld]" line showed up four times in one card. One
    // line per label, counts added, biggest first.
    groups.forEach(function (group) {
      group.rows = mergeRows(group.rows).sort(function (a, b) { return b.value - a.value; });
    });
    groups.sort(function (a, b) { return b.total - a.total; });
    if (!groups.length) {
      holder.appendChild(emptyBox("", "nothingYet"));
      return;
    }

    groups.forEach(function (group) {
      var card = document.createElement("div");
      card.className = "group";
      var id = document.createElement("div");
      id.className = "id";
      id.textContent = group.id || "\u2014";
      card.appendChild(id);
      var name = document.createElement("div");
      name.className = "nm";
      name.textContent = group.name;
      card.appendChild(name);
      group.rows.slice(0, 6).forEach(function (row) {
        var line = document.createElement("code");
        line.title = row.label;
        var count = document.createElement("b");
        count.textContent = num(row.value);
        line.appendChild(count);
        line.appendChild(document.createTextNode(row.label));
        card.appendChild(line);
      });
      holder.appendChild(card);
    });
  }

  /* The stages of an attack, in the order the sensor saw them. Built by
     walking the captured sessions and collapsing a run of commands the rules
     put under one technique into a single step, which is what makes it read
     as a plan rather than as a transcript. */
  var playbook = { steps: [], timer: null, at: 0 };

  function renderPlaybook(sessions) {
    var holder = el("playbook");
    if (!holder) { return; }
    holder.textContent = "";
    if (playbook.timer) { clearTimeout(playbook.timer); playbook.timer = null; }

    var steps = [];
    var seen = {};
    (sessions || []).forEach(function (session) {
      var last = "";
      (session.commands || []).forEach(function (entry) {
        var id = entry.technique_id || "";
        if (!id) { return; }
        if (id === last) {
          // Same stage, another command in it.
          if (seen[id] && seen[id].commands.indexOf(entry.command) < 0 && seen[id].commands.length < 4) {
            seen[id].commands.push(entry.command);
          }
          return;
        }
        last = id;
        if (seen[id]) {
          if (seen[id].commands.indexOf(entry.command) < 0 && seen[id].commands.length < 4) {
            seen[id].commands.push(entry.command);
          }
          return;
        }
        seen[id] = { id: id, name: entry.technique || id, commands: [entry.command] };
        steps.push(seen[id]);
      });
    });

    var section = el("playbook-play");
    if (!steps.length) {
      holder.hidden = true;
      if (section) { section.hidden = true; }
      return;
    }
    holder.hidden = false;
    if (section) { section.hidden = false; }
    playbook.steps = steps;

    steps.forEach(function (step, index) {
      var item = document.createElement("li");
      var number = document.createElement("span");
      number.className = "step";
      number.textContent = index + 1;
      item.appendChild(number);

      var body = document.createElement("div");
      var what = document.createElement("div");
      what.className = "what";
      what.textContent = step.name;
      body.appendChild(what);
      var tech = document.createElement("div");
      tech.className = "pb-tech";
      tech.textContent = step.id;
      body.appendChild(tech);
      step.commands.forEach(function (command) {
        var code = document.createElement("code");
        code.textContent = "$ " + command;
        body.appendChild(code);
      });
      item.appendChild(body);
      holder.appendChild(item);
    });
  }

  // Walk the stages one at a time, so a room can follow what is happening.
  // The step being played is outlined as well as undimmed: with a single
  // stage, dimming the rest and undimming it happens in the same frame and
  // nothing visibly changes at all, which is why the button looked dead.
  function playPlaybook() {
    var items = el("playbook").querySelectorAll("li");
    if (!items.length) { return; }
    if (playbook.timer) { clearTimeout(playbook.timer); playbook.timer = null; }
    playbook.at = 0;
    var button = el("playbook-play");
    items.forEach(function (item) {
      item.classList.add("dim");
      item.style.outline = "";
    });

    function mark(item, on) {
      if (!item) { return; }
      if (on) {
        item.style.outline = "1px solid " + token("--amber", "#f2a33c");
        item.style.outlineOffset = "2px";
        if (item.scrollIntoView) {
          item.scrollIntoView({ block: "nearest", behavior: reducedMotion ? "auto" : "smooth" });
        }
      } else {
        item.style.outline = "";
      }
    }

    function step() {
      if (playbook.at >= items.length) {
        items.forEach(function (item) {
          item.classList.remove("dim");
          mark(item, false);
        });
        playbook.timer = null;
        if (button) { button.textContent = t("playbookPlay"); }
        return;
      }
      var current = items[playbook.at];
      if (playbook.at > 0) { mark(items[playbook.at - 1], false); }
      current.classList.remove("dim");
      mark(current, true);
      if (button) { button.textContent = t("playbookPlay") + " " + (playbook.at + 1) + "/" + items.length; }
      playbook.at += 1;
      playbook.timer = setTimeout(step, 900);
    }
    step();
  }

  /* ---------- has your password been tried here? ---------- */

  /* Rules over the string itself, not a strength meter: what matters on this
     page is the shape of the thing, because that is the shape the lists above
     are full of. */
  function passwordAnatomy(value) {
    var tags = [];
    var lower = value.toLowerCase();
    if (!value) { return tags; }
    if (/^\d+$/.test(value)) { tags.push(t("tagDigits")); }
    if (/^(0123456789|123456789|12345678|1234567|123456|12345|1234|123)$/.test(value)) {
      tags.push(t("tagSequence"));
    }
    if (/^(qwerty|asdf|zxcv|1qaz2wsx|qazwsx|q1w2e3)/.test(lower)) { tags.push(t("tagKeyboard")); }
    if (DEFAULTS.indexOf(lower) >= 0) { tags.push(t("tagFactory")); }
    if (value.length < 8) { tags.push(t("tagShort")); }
    if (/^[a-z]+$/.test(lower) && value.length >= 4) { tags.push(t("tagWord")); }
    if (/[0-9]$/.test(value) && /^[a-z]+/i.test(value)) { tags.push(t("tagWordDigits")); }
    // A swap inside a word, not merely a digit somewhere: xc3511 is a
    // factory default, not somebody being clever with P@ssw0rd.
    if (/[a-z][@04315$][a-z]/i.test(value)) { tags.push(t("tagLeet")); }
    return tags;
  }

  // Factory credentials, from the lists the sensor itself accepts.
  var DEFAULTS = [
    "xc3511", "vizxv", "admin", "root", "1234", "support", "default", "password",
    "888888", "666666", "54321", "juantech", "anko", "zlxx", "7ujmko0admin",
    "system", "guest", "service", "supervisor", "ubnt", "klv123", "zte521"
  ];

  function checkGuess() {
    var holder = el("guess-out");
    var value = el("guess-input").value.trim();
    holder.textContent = "";
    if (!value) { return; }

    var data = state.data || {};
    var passwords = data.passwords || [];
    var pairs = (data.pairs || []).filter(function (pair) { return pair.password === value; });
    var rank = -1;
    var tries = 0;
    passwords.forEach(function (row, index) {
      if (row.label === value) { rank = index + 1; tries = row.value; }
    });
    // The two lists are cut at twelve rows each, so a password can be in the
    // pairs and not in the ranking. Saying "not seen" above "sent against
    // root" would be the page contradicting itself in two lines.
    if (rank < 0 && pairs.length) {
      tries = pairs.reduce(function (sum, pair) { return sum + (pair.tries || 0); }, 0);
    }
    var seen = rank > 0 || pairs.length > 0;

    var verdict = document.createElement("div");
    verdict.className = "verdict " + (seen ? "hit" : "miss");
    verdict.textContent = seen ? t("guessHit") : t("guessMiss");
    holder.appendChild(verdict);

    var detail = document.createElement("div");
    detail.className = "detail";
    if (seen) {
      detail.appendChild(document.createTextNode(t("guessTried")));
      var count = document.createElement("b");
      count.textContent = num(tries);
      detail.appendChild(count);
      detail.appendChild(document.createTextNode(
        rank > 0 ? t("guessTimes") + rank + t("guessRank") : t("guessTimesPlain")));
    } else {
      detail.textContent = t("guessNotInList");
    }
    holder.appendChild(detail);

    var tags = passwordAnatomy(value);
    if (tags.length) {
      var row = document.createElement("div");
      row.className = "guess-tags";
      tags.forEach(function (tag) {
        var chip = document.createElement("span");
        chip.textContent = tag;
        row.appendChild(chip);
      });
      holder.appendChild(row);
    }

    // Which accounts it was sent against, which is the part people recognise.
    if (pairs.length) {
      var line = document.createElement("div");
      line.className = "guess-pairs";
      line.appendChild(document.createTextNode(t("guessAgainst")));
      pairs.slice(0, 4).forEach(function (pair, index) {
        if (index > 0) { line.appendChild(document.createTextNode(", ")); }
        var who = document.createElement("b");
        who.textContent = (pair.username || t("empty")) + " (" + num(pair.tries) + ")";
        line.appendChild(who);
      });
      holder.appendChild(line);
    }
  }

  /* The counters count every event; the map can only draw the ones the GeoIP
     database resolves to a place. Those two numbers differ, visibly, and a
     page that shows both without saying so is lying by omission. */
  function renderCaveat() {
    var data = state.data || {};
    var note = el("map-caveat");
    // The map draws attack events, so the caveat's denominator is the
    // attack count, not every event: against the all-events total the
    // share claimed coverage of visits the map never tried to place.
    // Older exports carry only the total, and fall back to it.
    // Zero attack events is a real answer (visits only); fall back to
    // all events only for snapshots from before the field existed.
    var total = data.totals && data.totals.attack_events != null
      ? data.totals.attack_events
      : (data.totals && data.totals.events) || 0;
    // The export may send the unlocated count directly; otherwise it is the
    // gap between the total and what GeoIP placed.
    var unlocated = data.totals && typeof data.totals.unlocated_events === "number"
      ? data.totals.unlocated_events
      : total - (data.located_events || 0);
    var located = total - unlocated;

    if (!total || !located || located >= total) {
      note.hidden = true;
      return;
    }
    // Two decimals, and never rounded up to 100: 619,134 of 619,392 is
    // 99.96%, and writing 100% would claim the globe covers everything.
    var share = ((located / total) * 100).toFixed(2);
    note.textContent = t("mapCaveatA") + num(located) + t("mapCaveatB") + num(total) +
                       t("mapCaveatC") + share + "%" +
                       t("mapCaveatD").replace("{unlocated}", num(unlocated));
    note.hidden = false;
  }

  function bindInteractions() {
    // Find yourself: Enter in the box or the button both run the search.
    var input = el("finder-input");
    var go = el("finder-go");
    if (input) {
      input.addEventListener("keydown", function (event) {
        if (event.key === "Enter") { event.preventDefault(); findMe(); }
      });
    }
    if (go) { go.addEventListener("click", findMe); }

    // A click on the map background, or Escape, clears a drill-down focus.
    var svg = el("map");
    if (svg) {
      svg.addEventListener("click", function (event) {
        if (event.target === svg || event.target.classList.contains("sphere")) { clearFocus(); }
      });
    }
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") { clearFocus(); }
    });
  }

  /* ---------- the terminal a visitor can type in ---------- */

  /* The same answers the honeypot gives, in the page. Watching a replay shows
     what an attack looks like; typing `cat /opt/app/.env` yourself is what
     makes people understand what the box is offering and why none of it is
     real. The filesystem is generated from config/filesystem.yaml by
     tools/shell_export.py and a test fails the build if the two drift, so the
     claim on the page stays true. The command outputs below are ported from
     src/ssh/command_registry.cpp, string for string.

     Nothing is evaluated. Every branch here returns a literal or something
     read out of that map. */

  var term = {
    fs: null,
    cwd: "/root",
    user: "root",
    host: "srv-web-03",
    target: "",
    env: {},
    history: [],
    cursor: 0,
    closed: false
  };

  var TERM_ENV = [
    ["HOME", "/root"],
    ["USER", "root"],
    ["SHELL", "/bin/bash"],
    ["PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
    ["TERM", "xterm-256color"],
    ["LANG", "en_US.UTF-8"],
    ["PWD", "/root"]
  ];

  var TERM_WHICH = {
    bash: "/bin/bash", sh: "/bin/sh", ls: "/bin/ls", cat: "/bin/cat",
    wget: "/usr/bin/wget", curl: "/usr/bin/curl", python3: "/usr/bin/python3",
    perl: "/usr/bin/perl", gcc: "/usr/bin/gcc", git: "/usr/bin/git",
    docker: "/usr/bin/docker", systemctl: "/usr/bin/systemctl",
    crontab: "/usr/bin/crontab", nc: "/usr/bin/nc"
  };

  function termSplit(line) {
    var out = [];
    var current = "";
    var quote = "";
    var has = false;
    for (var i = 0; i < line.length; i += 1) {
      var ch = line.charAt(i);
      if (quote) {
        if (ch === quote) { quote = ""; } else { current += ch; }
        has = true;
      } else if (ch === "'" || ch === "\"") {
        quote = ch;
        has = true;
      } else if (ch === " " || ch === "\t") {
        if (has) { out.push(current); current = ""; has = false; }
      } else {
        current += ch;
        has = true;
      }
    }
    if (has) { out.push(current); }
    return out;
  }

  function termOperands(argv) {
    return argv.slice(1).filter(function (item) { return item.charAt(0) !== "-"; });
  }

  function termFlag(argv, letter) {
    for (var i = 1; i < argv.length; i += 1) {
      var item = argv[i];
      if (item.charAt(0) === "-" && item.charAt(1) !== "-" && item.indexOf(letter, 1) > 0) {
        return true;
      }
    }
    return false;
  }

  /* Absolute path from whatever was typed. The daemon does this in Vfs,
     including the part where a path that cannot be resolved falls back to the
     working directory rather than escaping the root. */
  function termResolve(path) {
    if (!path) { return term.cwd; }
    var start = term.cwd;
    if (path === "~" || path.indexOf("~/") === 0) {
      start = "/root";
      path = path === "~" ? "" : path.slice(2);
    } else if (path.charAt(0) === "/") {
      start = "/";
    }
    var parts = start.split("/").concat(path.split("/"));
    var stack = [];
    parts.forEach(function (part) {
      if (!part || part === ".") { return; }
      if (part === "..") { stack.pop(); return; }
      stack.push(part);
    });
    return "/" + stack.join("/");
  }

  /* The node at a path, following links as the daemon's Vfs::canonical
     does: a link's target replaces it, ".." then applies to the target, and
     a walk past 40 links fails. With keepLink a link at the end is returned
     itself, as ls -l shows it. */
  function termFind(path, keepLink) {
    if (!term.fs) { return null; }
    var pending = path.split("/").filter(Boolean).reverse();
    var done = [];
    var hops = 0;
    while (pending.length) {
      var name = pending.pop();
      if (name === ".") { continue; }
      if (name === "..") { done.pop(); continue; }
      var node = term.fs["/" + done.concat([name]).join("/")];
      if (node && node.link && (pending.length || !keepLink)) {
        hops += 1;
        if (hops > 40) { return null; }
        if (node.link.charAt(0) === "/") { done = []; }
        node.link.split("/").filter(Boolean).reverse().forEach(function (part) {
          pending.push(part);
        });
        continue;
      }
      done.push(name);
    }
    return term.fs["/" + done.join("/")] || null;
  }

  function termShortCwd() {
    return term.cwd === "/root" ? "~" : term.cwd;
  }

  function termPad(value, width) {
    var out = String(value);
    while (out.length < width) { out = " " + out; }
    return out;
  }

  function termLongEntry(node, name) {
    var links = node.dir ? String(2 + ((node.children || []).length)) : "1";
    return node.mode + " " + links + " " + node.owner + " " + node.group + " " +
      termPad(node.dir ? 4096 : node.size, 6) + " " + node.mtime + " " + name +
      (node.link ? " -> " + node.link : "");
  }

  var TERM_COMMANDS = {
    ls: function (argv) {
      var targets = termOperands(argv);
      var asked = targets.length ? targets[0] : ".";
      var path = termResolve(asked);
      var long = termFlag(argv, "l");
      var hidden = termFlag(argv, "a");
      // -l shows a link named on the command line, not what it points at.
      var link = long && asked.charAt(asked.length - 1) !== "/" ? termFind(path, true) : null;
      var node = link && link.link ? link : termFind(path);
      if (!node) { return err("ls: cannot access '" + asked + "': No such file or directory\n"); }

      if (!node.dir) { return out(long ? termLongEntry(node, asked) + "\n" : asked + "\n"); }

      var names = (node.children || []).filter(function (name) {
        return hidden || name.charAt(0) !== ".";
      });
      if (!names.length) { return out(""); }
      if (!long) { return out(names.join("  ") + "\n"); }
      var text = "";
      names.forEach(function (name) {
        var child = termFind(path === "/" ? "/" + name : path + "/" + name, true);
        if (child) { text += termLongEntry(child, name) + "\n"; }
      });
      return out(text);
    },

    cd: function (argv) {
      var targets = termOperands(argv);
      var asked = targets.length ? targets[0] : "/root";
      var path = termResolve(asked === "-" ? "/root" : asked);
      var node = termFind(path);
      if (!node) { return err("bash: cd: " + asked + ": No such file or directory\n"); }
      if (!node.dir) { return err("bash: cd: " + asked + ": Not a directory\n"); }
      term.cwd = path;
      return out("");
    },

    pwd: function () { return out(term.cwd + "\n"); },

    cat: function (argv) {
      var targets = termOperands(argv);
      if (!targets.length) { return out(""); }
      var text = "";
      var bad = false;
      targets.forEach(function (target) {
        var node = termFind(termResolve(target));
        if (!node) { text += "cat: " + target + ": No such file or directory\n"; bad = true; return; }
        if (node.dir) { text += "cat: " + target + ": Is a directory\n"; bad = true; return; }
        text += node.content;
      });
      return bad ? err(text) : out(text);
    },

    head: function (argv) { return termHeadTail(argv, true); },
    tail: function (argv) { return termHeadTail(argv, false); },

    echo: function (argv) {
      var quiet = argv.length > 1 && argv[1] === "-n";
      var parts = argv.slice(quiet ? 2 : 1);
      return out(parts.join(" ") + (quiet ? "" : "\n"));
    },

    whoami: function () { return out(term.user + "\n"); },
    id: function () { return out("uid=0(root) gid=0(root) groups=0(root)\n"); },
    hostname: function () { return out(term.host + "\n"); },
    nproc: function () { return out("2\n"); },
    date: function () { return out("Mon Nov  2 06:31:02 UTC 2026\n"); },

    uname: function (argv) {
      var kernel = "5.15.0-91-generic";
      if (termFlag(argv, "a")) {
        return out("Linux " + term.host + " " + kernel +
          " #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n");
      }
      if (termFlag(argv, "r")) { return out(kernel + "\n"); }
      if (termFlag(argv, "m")) { return out("x86_64\n"); }
      if (termFlag(argv, "n")) { return out(term.host + "\n"); }
      return out("Linux\n");
    },

    uptime: function () {
      return out(" 06:31:02 up 5 days,  3:14,  1 user,  load average: 0.08, 0.12, 0.09\n");
    },

    w: function () {
      return out(" 06:31:02 up 5 days,  3:14,  1 user,  load average: 0.08, 0.12, 0.09\n" +
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n" +
        term.user + "     pts/0    198.51.100.23    06:30    0.00s  0.03s  0.00s -bash\n");
    },

    ps: function (argv) {
      if (termFlag(argv, "a") || argv.indexOf("aux") > 0 || termFlag(argv, "e")) {
        return out(
          "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" +
          "root           1  0.0  0.6 168404 11820 ?        Ss   Oct28   0:24 /sbin/init\n" +
          "root         412  0.0  0.4  61048  8104 ?        Ss   Oct28   0:03 /lib/systemd/systemd-journald\n" +
          "root         655  0.0  0.2  15420  5332 ?        Ss   Oct28   0:01 sshd: /usr/sbin/sshd -D\n" +
          "www-data    1104  0.0  1.1 214880 22440 ?        S    Oct28   0:12 nginx: worker process\n" +
          "postgres    1210  0.0  2.3 398124 46512 ?        Ss   Oct28   1:47 /usr/lib/postgresql/14/bin/postgres\n" +
          "deploy      2031  0.1  3.4 918244 68120 ?        Ssl  Oct28   4:02 /opt/app/bin/app --config /opt/app/.env\n" +
          "root       41122  0.0  0.3  17204  6980 ?        Ss   03:11  0:00 sshd: " + term.user + " [priv]\n" +
          "deploy     41880  0.0  0.1   9284  3120 ?        S    06:25  0:00 /bin/sh /opt/app/scripts/sync.sh\n");
      }
      return out("    PID TTY          TIME CMD\n" +
        "  41124 pts/0    00:00:00 bash\n" +
        "  41190 pts/0    00:00:00 ps\n");
    },

    free: function (argv) {
      if (termFlag(argv, "h")) {
        return out("               total        used        free      shared  buff/cache   available\n" +
          "Mem:           3.8Gi       1.1Gi       774Mi        12Mi       2.0Gi       2.5Gi\n" +
          "Swap:             0B          0B          0B\n");
      }
      return out("               total        used        free      shared  buff/cache   available\n" +
        "Mem:         4030400     1128848      792504       12544     2089048     2574592\n" +
        "Swap:              0           0           0\n");
    },

    df: function (argv) {
      if (termFlag(argv, "h")) {
        return out("Filesystem      Size  Used Avail Use% Mounted on\n" +
          "/dev/vda1        79G   24G   52G  32% /\n" +
          "tmpfs           1.9G     0  1.9G   0% /dev/shm\n" +
          "tmpfs           394M  1.1M  393M   1% /run\n");
      }
      return out("Filesystem     1K-blocks     Used Available Use% Mounted on\n" +
        "/dev/vda1       82437332 24518392  53728556  32% /\n" +
        "tmpfs            2015200        0   2015200   0% /dev/shm\n");
    },

    netstat: function () {
      return out("Active Internet connections (servers and established)\n" +
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n" +
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n" +
        "tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN\n" +
        "tcp        0      0 127.0.0.1:8000          0.0.0.0:*               LISTEN\n" +
        "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n" +
        "tcp        0    312 10.0.3.14:22            198.51.100.23:51234     ESTABLISHED\n" +
        "tcp6       0      0 :::22                   :::*                    LISTEN\n");
    },

    env: function () {
      var text = "";
      TERM_ENV.forEach(function (pair) {
        var value = term.env[pair[0]];
        if (value === undefined) { value = pair[0] === "PWD" ? term.cwd : pair[1]; }
        text += pair[0] + "=" + value + "\n";
      });
      Object.keys(term.env).forEach(function (key) {
        var known = TERM_ENV.some(function (pair) { return pair[0] === key; });
        if (!known) { text += key + "=" + term.env[key] + "\n"; }
      });
      return out(text);
    },

    which: function (argv) {
      var text = "";
      var missing = false;
      termOperands(argv).forEach(function (name) {
        if (TERM_WHICH[name]) { text += TERM_WHICH[name] + "\n"; } else { missing = true; }
      });
      return missing ? err(text) : out(text);
    },

    history: function () {
      var text = "";
      term.history.forEach(function (entry, index) {
        text += "  " + (index + 1) + "  " + entry + "\n";
      });
      return out(text);
    },

    su: function () { return err("su: Authentication failure\n"); },

    sudo: function (argv) {
      if (argv.length < 2) { return err("usage: sudo [-u user] command\n"); }
      return out("");
    },

    crontab: function (argv) {
      if (termFlag(argv, "l")) {
        return out("17 *    * * *   cd / && run-parts --report /etc/cron.hourly\n");
      }
      if (termFlag(argv, "e")) { return out("crontab: installing new crontab\n"); }
      if (termFlag(argv, "r")) { return out(""); }
      return out("crontab: usage error: file name must be specified for replace\n");
    },

    chmod: function (argv) {
      var targets = termOperands(argv);
      if (targets.length < 2) { return err("chmod: missing operand\n"); }
      for (var i = 1; i < targets.length; i += 1) {
        if (!termFind(termResolve(targets[i]))) {
          return err("chmod: cannot access '" + targets[i] + "': No such file or directory\n");
        }
      }
      return out("");
    },

    rm: function (argv) {
      var force = termFlag(argv, "f");
      var text = "";
      var bad = false;
      termOperands(argv).forEach(function (target) {
        if (!termFind(termResolve(target)) && !force) {
          text += "rm: cannot remove '" + target + "': No such file or directory\n";
          bad = true;
        }
      });
      return bad ? err(text) : out(text);
    },

    mkdir: function (argv) {
      if (!termOperands(argv).length) { return err("mkdir: missing operand\n"); }
      return out("");
    },

    touch: function (argv) {
      if (!termOperands(argv).length) { return err("touch: missing file operand\n"); }
      return out("");
    },

    wget: function (argv) { return termFetch(argv, "wget"); },
    curl: function (argv) { return termFetch(argv, "curl"); },

    clear: function () { el("shell-screen").textContent = ""; return out(""); },

    exit: function () {
      term.closed = true;
      return out("logout\n");
    },

    top: function () {
      return out("top - 06:31:02 up 5 days,  3:14,  1 user,  load average: 0.08, 0.12, 0.09\n" +
        "Tasks: 112 total,   1 running, 111 sleeping,   0 stopped,   0 zombie\n" +
        "%Cpu(s):  1.3 us,  0.7 sy,  0.0 ni, 97.8 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st\n" +
        "MiB Mem :   3936.0 total,    793.3 free,   1102.4 used,   2040.3 buff/cache\n" +
        "MiB Swap:      0.0 total,      0.0 free,      0.0 used.   2514.1 avail Mem\n" +
        "\n" +
        "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n" +
        "   2031 deploy    20   0  918244  68120  12044 S   0.7   1.7   4:02.11 app\n" +
        "   1210 postgres  20   0  398124  46512  44120 S   0.3   1.2   1:47.80 postgres\n" +
        "      1 root      20   0  168404  11820   8204 S   0.0   0.3   0:24.07 systemd\n");
    },

    apt: function (argv) {
      var action = argv.length > 1 ? argv[1] : "";
      if (action === "update") {
        return out("Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n" +
          "Get:2 http://security.ubuntu.com/ubuntu jammy-security InRelease [110 kB]\n" +
          "Fetched 110 kB in 1s (142 kB/s)\n" +
          "Reading package lists... Done\n");
      }
      if (action === "install" || action === "-y") {
        return out("Reading package lists... Done\n" +
          "Building dependency tree... Done\n" +
          "Reading state information... Done\n" +
          "E: Unable to locate package\n");
      }
      return out("apt 2.4.11 (amd64)\n");
    },

    systemctl: function (argv) {
      var action = argv.length > 1 ? argv[1] : "";
      if (action === "status") {
        return out("* ssh.service - OpenBSD Secure Shell server\n" +
          "     Loaded: loaded (/lib/systemd/system/ssh.service; enabled; vendor preset: enabled)\n" +
          "     Active: active (running) since Sat 2026-10-28 03:02:11 UTC; 5 days ago\n" +
          "   Main PID: 655 (sshd)\n" +
          "      Tasks: 1 (limit: 4617)\n");
      }
      if (action === "list-units" || action === "list-unit-files") {
        return out("UNIT FILE                 STATE    VENDOR PRESET\n" +
          "ssh.service               enabled  enabled\n" +
          "nginx.service             enabled  enabled\n" +
          "postgresql.service        enabled  enabled\n");
      }
      return out("");
    },

    service: function (argv) {
      if (argv.length >= 3) { return out(" * " + argv[1] + " is running\n"); }
      return out("");
    },

    ifconfig: function () {
      return out("ens3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n" +
        "        inet 10.0.3.14  netmask 255.255.255.0  broadcast 10.0.3.255\n" +
        "        inet6 fe80::17ff:fe09:9267  prefixlen 64  scopeid 0x20<link>\n" +
        "        ether 02:00:17:09:92:67  txqueuelen 1000  (Ethernet)\n" +
        "        RX packets 8824119  bytes 2914884012 (2.9 GB)\n" +
        "        TX packets 7120043  bytes 1884221904 (1.8 GB)\n" +
        "\n" +
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n" +
        "        inet 127.0.0.1  netmask 255.0.0.0\n" +
        "        loop  txqueuelen 1000  (Local Loopback)\n");
    },

    ip: function (argv) {
      var route = argv.slice(1).some(function (a) { return a === "r" || a === "route"; });
      if (route) {
        return out("default via 10.0.3.1 dev ens3 proto dhcp src 10.0.3.14 metric 100\n" +
          "10.0.3.0/24 dev ens3 proto kernel scope link src 10.0.3.14\n");
      }
      return out("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default\n" +
        "    inet 127.0.0.1/8 scope host lo\n" +
        "2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n" +
        "    link/ether 02:00:17:09:92:67 brd ff:ff:ff:ff:ff:ff\n" +
        "    inet 10.0.3.14/24 brd 10.0.3.255 scope global dynamic ens3\n");
    },

    "export": function (argv) {
      // The daemon stores it in the session's environment and says nothing.
      for (var i = 1; i < argv.length; i += 1) {
        var equals = argv[i].indexOf("=");
        if (equals > 0) { term.env[argv[i].slice(0, equals)] = argv[i].slice(equals + 1); }
      }
      return out("");
    },

    grep: function (argv) {
      var targets = termOperands(argv);
      if (targets.length < 2) { return err("usage: grep [OPTION]... PATTERNS [FILE]...\n"); }
      var pattern = targets[0];
      var text = "";
      var matched = false;
      for (var i = 1; i < targets.length; i += 1) {
        var node = termFind(termResolve(targets[i]));
        if (!node || node.dir) {
          text += "grep: " + targets[i] + ": No such file or directory\n";
          continue;
        }
        // A plain substring search, never a regular expression, for the
        // reason the daemon gives: the pattern comes from an attacker, and a
        // backtracking engine on attacker input is a denial of service.
        node.content.split("\n").forEach(function (line) {
          if (line.indexOf(pattern) >= 0) { text += line + "\n"; matched = true; }
        });
      }
      return matched ? out(text) : err(text);
    },

    help: function () {
      return hint(t("shellHelp") + "\n  " + Object.keys(TERM_COMMANDS).sort().join("  ") + "\n");
    }
  };

  /* python, perl, sh, bash and php. Script content is never run, by the
     daemon or here, and a quiet exit is what a short script looks like from
     the outside. */
  function termInterpreter(argv) {
    if (argv.length > 1 && argv[1] === "--version") {
      return out(argv[0] === "python3" ? "Python 3.10.12\n" : "v5.34.0\n");
    }
    return out("");
  }
  ["python", "python3", "perl", "sh", "bash", "php"].forEach(function (name) {
    TERM_COMMANDS[name] = termInterpreter;
  });
  TERM_COMMANDS.dir = TERM_COMMANDS.ls;
  TERM_COMMANDS.who = TERM_COMMANDS.w;
  TERM_COMMANDS.ss = TERM_COMMANDS.netstat;
  TERM_COMMANDS.printenv = TERM_COMMANDS.env;
  TERM_COMMANDS.whereis = TERM_COMMANDS.which;
  TERM_COMMANDS.chown = TERM_COMMANDS.chmod;
  TERM_COMMANDS.logout = TERM_COMMANDS.exit;
  TERM_COMMANDS.htop = TERM_COMMANDS.top;
  TERM_COMMANDS["apt-get"] = TERM_COMMANDS.apt;

  function out(text) { return { text: text, kind: "out" }; }
  function err(text) { return { text: text, kind: "err" }; }
  function hint(text) { return { text: text, kind: "hint" }; }

  function termHeadTail(argv, fromTop) {
    var targets = termOperands(argv);
    if (!targets.length) { return out(""); }
    var node = termFind(termResolve(targets[0]));
    if (!node) { return err("head: cannot open '" + targets[0] + "' for reading: No such file or directory\n"); }
    if (node.dir) { return err("head: error reading '" + targets[0] + "': Is a directory\n"); }
    var lines = node.content.replace(/\n$/, "").split("\n");
    var take = 10;
    var chosen = fromTop ? lines.slice(0, take) : lines.slice(Math.max(0, lines.length - take));
    return out(chosen.join("\n") + "\n");
  }

  /* The download commands. The honeypot really does fetch the URL, on a
     worker thread, into an encrypted quarantine it never opens. The page
     fetches nothing at all and says so, because a page that reached out to an
     attacker's URL on a visitor's behalf would be a hazard rather than a
     demonstration. */
  function termFetch(argv, name) {
    var url = "";
    for (var i = 1; i < argv.length; i += 1) {
      if (/^(https?|ftp|tftp):\/\//.test(argv[i])) { url = argv[i]; break; }
    }
    if (!url) {
      return name === "wget"
        ? err("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
        : err("curl: try 'curl --help' for more information\n");
    }
    return hint(t("shellNoFetch") + "\n");
  }

  /* The prompt as a terminal paints it: user@host in blue, the path bright,
     root's # in red. The text is the one the honeypot prints, because that is
     what an attacker sees; the colours are the terminal's, not the server's,
     which is exactly how it works when you are logged in from one. */
  function termPromptNodes() {
    var frag = document.createDocumentFragment();
    var user = document.createElement("span");
    user.className = "pu";
    user.textContent = term.user + "@" + term.host;
    frag.appendChild(user);
    var path = document.createElement("span");
    path.className = "pp";
    path.textContent = ":" + termShortCwd();
    frag.appendChild(path);
    var sigil = document.createElement("span");
    sigil.className = "pg";
    sigil.textContent = "# ";
    frag.appendChild(sigil);
    return frag;
  }

  /* How the session began. A visitor on Kali types this and reads exactly
     this back, so the page shows it rather than dropping them at a prompt out
     of nowhere: the local prompt, the ssh, and the message of the day the
     honeypot really sends, copied from src/ssh/ssh_service.cpp. */
  var TERM_MOTD = [
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)",
    "",
    " * Documentation:  https://help.ubuntu.com",
    " * Management:     https://landscape.canonical.com",
    " * Support:        https://ubuntu.com/advantage",
    "",
    "Last login: Mon Nov  2 03:11:07 2026 from 10.0.3.9"
  ];

  function termOpening() {
    var screen = el("shell-screen");
    var host = term.target || "<host>";

    var top = document.createElement("div");
    top.className = "replay-line";
    top.appendChild(termSpan("pf", "\u250c\u2500\u2500("));
    top.appendChild(termSpan("pu", "kali\u327fkali"));
    top.appendChild(termSpan("pf", ")-["));
    top.appendChild(termSpan("pp", "~"));
    top.appendChild(termSpan("pf", "]"));
    screen.appendChild(top);

    var bottom = document.createElement("div");
    bottom.className = "replay-line";
    bottom.appendChild(termSpan("pf", "\u2514\u2500"));
    bottom.appendChild(termSpan("pg", "$ "));
    bottom.appendChild(termSpan("rcmd", "ssh root@" + host));
    screen.appendChild(bottom);

    termWrite("root@" + host + "'s password: \n", "motd");
    termWrite(TERM_MOTD.join("\n") + "\n", "motd");
  }

  function termSpan(className, text) {
    var node = document.createElement("span");
    node.className = className;
    node.textContent = text;
    return node;
  }

  function termWrite(text, kind) {
    if (text === "") { return; }
    var screen = el("shell-screen");
    var block = document.createElement("div");
    block.className = kind === "out" ? "out" : kind;
    block.textContent = text.replace(/\n$/, "");
    screen.appendChild(block);
  }

  function termEcho(line) {
    var screen = el("shell-screen");
    var row = document.createElement("div");
    row.className = "replay-line";
    row.appendChild(termPromptNodes());
    var typed = document.createElement("span");
    typed.className = "rcmd";
    typed.textContent = line;
    row.appendChild(typed);
    screen.appendChild(row);
  }

  function termRun(line) {
    termEcho(line);
    var trimmed = line.trim();
    if (trimmed) { term.history.push(trimmed); }
    term.cursor = term.history.length;

    if (!trimmed) { return; }
    if (term.closed) { return; }

    // One command, not a pipeline. The daemon parses segments and answers the
    // first; the page says plainly that it is reading only the first word.
    var argv = termSplit(trimmed.split("|")[0].split(";")[0]);
    if (!argv.length) { return; }
    var name = argv[0];

    var handler = TERM_COMMANDS[name];
    if (handler) {
      var result = handler(argv);
      termWrite(result.text, result.kind);
      if (term.closed) { termWrite(t("shellClosed"), "hint"); }
      return;
    }
    termWrite("bash: " + name + ": command not found\n", "err");
  }

  function termReset() {
    term.cwd = "/root";
    term.closed = false;
    term.history = [];
    term.cursor = 0;
    term.env = {};
    el("shell-screen").textContent = "";
    termOpening();
    termWrite("\n" + t("shellWelcome"), "hint");
    termSyncPrompt();
  }

  function termSyncPrompt() {
    var holder = el("shell-prompt");
    holder.textContent = "";
    holder.appendChild(termPromptNodes());
    var input = el("shell-input");
    input.disabled = term.closed;
  }

  function startTerminal() {
    var section = el("shell-section");
    var form = el("shell-form");
    var input = el("shell-input");
    if (!section || !form || !input) { return; }

    fetch("data/shell.json", { cache: "no-store" }).then(function (response) {
      if (!response.ok) { throw new Error("shell.json " + response.status); }
      return response.json();
    }).then(function (payload) {
      term.fs = payload.files || null;
      term.host = payload.hostname || term.host;
      term.target = state.host || "";
      section.hidden = false;
      termReset();
    }).catch(function () {
      // Without the filesystem there is nothing honest to answer with.
      section.hidden = true;
    });

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var line = input.value;
      input.value = "";
      termRun(line);
      termSyncPrompt();
      var screen = el("shell-screen");
      screen.scrollTop = screen.scrollHeight;
    });

    input.addEventListener("keydown", function (event) {
      if (event.key !== "ArrowUp" && event.key !== "ArrowDown") { return; }
      event.preventDefault();
      if (!term.history.length) { return; }
      term.cursor += event.key === "ArrowUp" ? -1 : 1;
      term.cursor = Math.max(0, Math.min(term.history.length, term.cursor));
      input.value = term.cursor < term.history.length ? term.history[term.cursor] : "";
    });

    el("shell-reset").addEventListener("click", function () {
      termReset();
      input.focus();
    });

    // A click anywhere on the screen puts the caret back in the prompt, the
    // way clicking a terminal window does.
    el("shell-screen").addEventListener("click", function () {
      if (!term.closed) { input.focus(); }
    });
  }

  /* ---------- the boot sequence ---------- */

  /* The daemon coming up, typed out before the page appears. It is theatre,
     but the lines are the real surfaces and the real enrichment, and it buys
     the thing underneath the time it needs to fetch its data. Skipped whole
     under reduced motion, and skipped for the rest of the session once
     somebody has dismissed it, because the second viewing is an obstacle.
     The lines live in the language dictionaries, not here: a log fixed in
     one language stays in that language whatever the visitor chose. */
  function bootLines() {
    var table = STRINGS[lang] || {};
    return table.bootLines || FALLBACK.bootLines || [];
  }
  var BOOT_SKIPPED = "arapuca-boot-skipped";

  function runBoot() {
    var overlay = el("boot");
    var log = el("boot-log");
    if (!overlay || !log) { return; }
    if (reducedMotion) { return; }
    try { if (sessionStorage.getItem(BOOT_SKIPPED) === "1") { return; } } catch (error) { /* private window */ }

    overlay.hidden = false;

    // The schedule is wall clock, not a chain of six millisecond timeouts:
    // a browser is free to stretch a short timer, and on a throttled tab the
    // chain ran three times slower than it reads here. Asking the clock where
    // we should be means the sequence takes the same two seconds everywhere,
    // and it ends on its own even if a frame is missed.
    var CHAR_MS = 6;
    var LINE_MS = 95;
    var plan = [];
    var total = 0;
    var lines = bootLines();
    lines.forEach(function (entry) {
      plan.push({ start: total, chars: entry[0].length });
      total += entry[0].length * CHAR_MS + LINE_MS;
    });

    var started = null;
    var frame = null;
    var line = 0;
    var column = 0;
    var painted = "";
    var finished = false;

    function text() {
      var out = "";
      for (var i = 0; i < line && i < lines.length; i += 1) {
        out += bootLine(lines[i], lines[i][0].length);
      }
      if (line < lines.length) { out += bootLine(lines[line], column); }
      return out;
    }

    function paint() {
      var next = text();
      if (next === painted) { return; }
      painted = next;
      log.textContent = "";
      // Built as nodes rather than innerHTML: the lines are ours, but the
      // habit of handing strings to the parser is not one to keep.
      next.split("\n").forEach(function (row, index) {
        if (index > 0) { log.appendChild(document.createTextNode("\n")); }
        var mark = row.indexOf("\u0000");
        if (mark < 0) {
          log.appendChild(document.createTextNode(row));
          return;
        }
        log.appendChild(document.createTextNode(row.slice(0, mark)));
        var tag = document.createElement("span");
        tag.className = "ok";
        tag.textContent = row.slice(mark + 1);
        log.appendChild(tag);
      });
      var cursor = document.createElement("span");
      cursor.className = "boot-cursor";
      log.appendChild(cursor);
    }

    function tick(now) {
      if (finished) { return; }
      if (started === null) { started = now; }
      var elapsed = now - started;
      if (elapsed >= total) { return done(false); }

      for (var i = 0; i < plan.length; i += 1) {
        var typing = plan[i].start + plan[i].chars * CHAR_MS;
        if (elapsed >= typing + LINE_MS) { line = i + 1; column = 0; continue; }
        if (elapsed >= plan[i].start) {
          line = i;
          column = Math.min(plan[i].chars, Math.floor((elapsed - plan[i].start) / CHAR_MS));
          break;
        }
      }
      paint();
      frame = requestAnimationFrame(tick);
    }

    function done(skipped) {
      if (finished) { return; }
      finished = true;
      if (frame) { cancelAnimationFrame(frame); }
      line = lines.length;
      paint();
      if (skipped) {
        try { sessionStorage.setItem(BOOT_SKIPPED, "1"); } catch (error) { /* private window */ }
      }
      overlay.classList.add("done");
      setTimeout(function () { overlay.hidden = true; }, 480);
      document.removeEventListener("keydown", onSkip, true);
      document.removeEventListener("pointerdown", onSkip, true);
    }

    function onSkip() { done(true); }
    document.addEventListener("keydown", onSkip, true);
    document.addEventListener("pointerdown", onSkip, true);
    // A visible button, not just a keypress: the overlay covers the page,
    // and a visitor on a touchscreen has no key to press.
    var skipButton = el("boot-skip");
    if (skipButton) { skipButton.addEventListener("click", onSkip); }
    frame = requestAnimationFrame(tick);
  }

  // A line as "name .... tag", with a null byte marking where the tag starts
  // so the painter can colour it without parsing anything back.
  function bootLine(entry, upto) {
    var name = entry[0].slice(0, upto);
    if (!entry[0]) { return "\n"; }
    // A line still being typed carries no newline, or the cursor would blink
    // on the row below the words it belongs to.
    if (upto < entry[0].length) { return name; }
    if (!entry[1]) { return name + "\n"; }
    var dots = Math.max(2, 58 - name.length);
    return name + " " + new Array(dots).join(".") + " \u0000" + entry[1] + "\n";
  }

  /* ---------- the password rain ---------- */

  /* Real passwords, falling behind the headline. The list comes from the
     export, so what drifts past is what the sensor was actually offered in
     the last thirty days. Throttled to twenty frames and paused with the
     tab, because decoration that costs a laptop its battery is not free. */
  var rain = { timer: null, words: [], columns: [], canvas: null, ctx: null, width: 0, height: 0, last: 0 };
  var RAIN_FALLBACK = ["123456", "root", "admin", "password", "12345678", "qwerty", "xc3511", "1234"];

  function startRain(data) {
    var canvas = el("rain");
    if (!canvas || reducedMotion || !canvas.getContext) { return; }
    rain.canvas = canvas;
    rain.ctx = canvas.getContext("2d");

    var words = [];
    (((data || {}).passwords) || []).forEach(function (row) {
      if (row.label && row.label !== "(empty)") { words.push(row.label); }
    });
    (((data || {}).usernames) || []).forEach(function (row) {
      if (row.label) { words.push(row.label); }
    });
    rain.words = words.length ? words : RAIN_FALLBACK;

    sizeRain();
    if (!rain.bound) {
      rain.bound = true;
      window.addEventListener("resize", sizeRain);
    }
    if (rain.timer) { cancelAnimationFrame(rain.timer); }
    rain.last = 0;
    rain.timer = requestAnimationFrame(rainFrame);
  }

  function sizeRain() {
    var canvas = rain.canvas;
    if (!canvas) { return; }
    var rect = canvas.getBoundingClientRect();
    var ratio = Math.min(2, window.devicePixelRatio || 1);
    rain.width = Math.max(1, Math.round(rect.width));
    rain.height = Math.max(1, Math.round(rect.height));
    canvas.width = Math.round(rain.width * ratio);
    canvas.height = Math.round(rain.height * ratio);
    rain.ctx.setTransform(ratio, 0, 0, ratio, 0, 0);

    var step = 13;
    var count = Math.max(1, Math.floor(rain.width / 15));
    rain.columns = [];
    for (var i = 0; i < count; i += 1) {
      rain.columns.push(newRainColumn(i, count, step, true));
    }
  }

  function newRainColumn(index, count, step, scatter) {
    // Several passwords chained into one falling strand. One word on its own
    // is six characters in a four hundred pixel column, which reads as
    // scattered litter rather than rain.
    var strand = "";
    while (strand.length < 22) {
      var word = rain.words[Math.floor(Math.random() * rain.words.length)] || "root";
      strand += (strand ? "/" : "") + word;
    }
    strand = strand.slice(0, 30);
    return {
      x: Math.round((index + 0.5) * (rain.width / count)),
      // On the first fill the columns are spread over the whole height, so
      // the rain is already falling when the page appears rather than taking
      // half a minute to drift into view.
      y: scatter ? Math.random() * (rain.height + 200) - 100 : -strand.length * step - Math.random() * 260,
      word: strand,
      speed: 16 + Math.random() * 30,
      step: step
    };
  }

  function rainFrame(now) {
    rain.timer = requestAnimationFrame(rainFrame);
    if (document.hidden || !rain.ctx) { rain.last = now; return; }
    if (rain.last && now - rain.last < 50) { return; }
    var dt = rain.last ? Math.min(200, now - rain.last) : 50;
    rain.last = now;

    var ctx = rain.ctx;
    ctx.clearRect(0, 0, rain.width, rain.height);
    ctx.font = "11px " + token("--font-mono", "monospace");
    ctx.textBaseline = "top";
    var head = token("--cyan", "#4fd2c2");
    var body = token("--ink-faint", "#5e6e86");
    var count = rain.columns.length;

    rain.columns.forEach(function (column, index) {
      column.y += column.speed * dt / 1000;
      var letters = column.word.length;
      for (var i = 0; i < letters; i += 1) {
        var y = column.y - (letters - 1 - i) * column.step;
        if (y < -column.step || y > rain.height) { continue; }
        var fromHead = letters - 1 - i;
        ctx.globalAlpha = fromHead === 0 ? 0.9 : Math.max(0.1, 0.46 - fromHead * 0.022);
        ctx.fillStyle = fromHead === 0 ? head : body;
        ctx.fillText(column.word.charAt(i), column.x, y);
      }
      if (column.y - letters * column.step > rain.height) {
        rain.columns[index] = newRainColumn(index, count, column.step, false);
      }
    });
    ctx.globalAlpha = 1;
  }

  /* ---------- phosphor mode ---------- */

  /* A monochrome green tube, for a page that gets shown to a room. It is a
     palette swap and nothing more: every component reads tokens, so none of
     them needs to know a second theme exists. The globe is the exception,
     because it mixes its own shades, so it is redrawn. */
  var THEME_KEY = "arapuca-theme";

  function applyTheme(name) {
    var phosphor = name === "phosphor";
    document.documentElement.setAttribute("data-theme", phosphor ? "phosphor" : "slate");
    var button = el("theme-btn");
    if (button) { button.setAttribute("aria-pressed", phosphor ? "true" : "false"); }
    try { localStorage.setItem(THEME_KEY, phosphor ? "phosphor" : "slate"); } catch (error) { /* private window */ }
    if (state.data && state.world) { renderMap(); }
  }

  function initialTheme() {
    try { return localStorage.getItem(THEME_KEY) === "phosphor" ? "phosphor" : "slate"; }
    catch (error) { return "slate"; }
  }

  function boot() {
    // Language first: the boot log reads it, so choosing it after the boot
    // starts would leave the log in the default language.
    applyLanguage(initialLanguage());
    runBoot();
    applyTheme(initialTheme());
    var themeButton = el("theme-btn");
    if (themeButton) {
      themeButton.addEventListener("click", function () {
        applyTheme(themeButton.getAttribute("aria-pressed") === "true" ? "slate" : "phosphor");
      });
    }

    document.querySelectorAll(".lang-btn").forEach(function (button) {
      button.addEventListener("click", function () { applyLanguage(button.dataset.lang); });
    });
    bindMapGestures();
    bindInteractions();

    // Both fetches are awaited together and the page is drawn once. An
    // earlier version rendered from whichever arrived first and let the other
    // trigger a redraw, which raced: the map drew before the figures existed
    // and was never recoloured. One render with everything in hand has no
    // ordering to get wrong.
    function load(url, options) {
      return fetch(url, options).then(function (response) {
        if (!response.ok) { throw new Error(url + " " + response.status); }
        return response.json();
      });
    }

    // The public host is written beside this page by the deploy, never into
    // the committed data, so a page served without it simply shows the
    // placeholder.
    Promise.allSettled([
      load("data/live.json", { cache: "no-store" }),
      load(WORLD, {}),
      load("data/host.json", { cache: "no-store" })
    ]).then(function (settled) {
      state.host = settled[2].status === "fulfilled" && settled[2].value
        ? (settled[2].value.target || "") : "";
      if (settled[0].status === "fulfilled" && settled[0].value && settled[0].value.totals) {
        state.data = settled[0].value;
      } else {
        state.unavailable = true;
        state.data = {
          target: "", window: "30 days",
          totals: { events: 0, attackers: 0, sessions: 0, samples: 0, countries: 0 },
          countries: [], passwords: [], usernames: [], commands: [],
          techniques: [], recent: []
        };
      }

      state.world = settled[1].status === "fulfilled" ? settled[1].value : null;
      render();
      startRain(state.data);
      startTerminal();
      // Keep polling while the sensor has no events so an empty snapshot can
      // recover in an already-open tab.
      startLive();
    });

    var timer;
    window.addEventListener("resize", function () {
      clearTimeout(timer);
      timer = setTimeout(renderMap, 180);
    });
  }

  boot();
})();
