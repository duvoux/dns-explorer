// /dns: what exists to protect a domain. For each mechanism: what it is for, how it works, what can happen without it
// and what to choose; which algorithm signs and what really encrypts; and, once a domain has been analysed, where it
// stands on each line (its findings, lib/dnsText.ts).
// Checked on 26 December 2026 against the IANA lists of DNSSEC algorithms and digests, RFC 9904 and 9905 (DNSSEC),
// 8301 and 8463 (DKIM), 9989 and 9990 (DMARC), 8461 (MTA-STS), 7672 (DANE) and the documentation of Route 53.
import type { Lang } from './dnsText';
import type { Finding } from './dnsMail';

export type Topic = 'dnssec' | 'doh' | 'caa' | 'https' | 'spf' | 'dkim' | 'dmarc' | 'bimi' | 'mx' | 'sts' | 'dane' | 'tlsrpt';

/** `section`: the matching one in the article /articles/dns-security; `code`: a record, for a domain and the word that
 *  stands for the fingerprint of a key */
export const TOPICS: Record<Topic, { name: string; section?: number; tab?: 'dnssec' | 'mail' | 'records'; code?: (d: string, print: string) => string }> = {
  dnssec: { name: 'DNSSEC', section: 5, tab: 'dnssec', code: (d, p) => `${d}. DS 12345 13 2 <${p}>` },
  doh: { name: 'DoH, DoT, DoQ' },
  caa: { name: 'CAA', section: 6, tab: 'records', code: (d) => `${d}. CAA 0 issue "letsencrypt.org"` },
  https: { name: 'HTTPS, ECH', tab: 'records', code: (d) => `${d}. HTTPS 1 . alpn="h3,h2"` },
  spf: { name: 'SPF', section: 2, tab: 'mail', code: (d) => `${d}. TXT "v=spf1 mx include:_spf.google.com -all"` },
  dkim: { name: 'DKIM', section: 3, tab: 'mail', code: (d) => `s1._domainkey.${d}. TXT "v=DKIM1; k=rsa; p=MIIBIjANBg…"` },
  dmarc: { name: 'DMARC', section: 4, tab: 'mail', code: (d) => `_dmarc.${d}. TXT "v=DMARC1; p=none; rua=mailto:dmarc@${d}"` },
  bimi: { name: 'BIMI', section: 10, tab: 'mail', code: (d) => `default._bimi.${d}. TXT "v=BIMI1; l=https://${d}/logo.svg; a=https://${d}/logo.pem"` },
  mx: { name: 'MX, PTR', tab: 'mail', code: (d) => `${d}. MX 10 mail.${d}.` },
  sts: { name: 'MTA-STS', section: 9, tab: 'mail', code: (d) => `_mta-sts.${d}. TXT "v=STSv1; id=20261226"` },
  dane: { name: 'DANE', section: 7, tab: 'mail', code: (d, p) => `_25._tcp.mail.${d}. TLSA 3 1 1 <${p}>` },
  tlsrpt: { name: 'TLS-RPT', section: 9, tab: 'mail', code: (d) => `_smtp._tls.${d}. TXT "v=TLSRPTv1; rua=mailto:tls@${d}"` },
};

interface Line { what: string; how: string; risk: string; pick: string }
interface Text {
  title: string; lead: string; order: string; domain: string; print: string; risk: string; pick: string; article: string;
  algo: { title: string; lead: string; head: [string, string, string]; rows: { name: string; what: string; pick: string; ok: string; no: string }[]; why: string };
  groups: { title: string; sub: string; lines: Partial<Record<Topic, Line>> }[];
}

export const GUIDE: Record<Lang, Text> = {
  fr: {
    title: 'Ce qui existe pour protéger un domaine',
    lead: 'À quoi sert chaque protection, ce qu’on risque sans elle, et quoi choisir.',
    order: 'Par où commencer : SPF, DKIM et DMARC, puis CAA et DNSSEC, puis MTA-STS avec TLS-RPT.',
    domain: 'exemple.fr', print: 'empreinte SHA-256 de la clé', risk: 'Le risque', pick: 'À choisir', article: 'Tout le détail dans l’article',
    algo: {
      title: 'Signer ou chiffrer : quoi choisir',
      lead: 'Signer prouve qu’une réponse ou un message est authentique. Chiffrer empêche de le lire. DNSSEC et DKIM signent : ils ne cachent rien.',
      head: ['À choisir', 'Possible', 'À éviter'],
      rows: [
        { name: 'DNSSEC', what: 'signe les réponses', pick: 'ECDSA P-256 (13)', ok: 'Ed25519 (15), RSA 2048 (8)', no: 'SHA-1 (5, 7), RSA/SHA-512 (10)' },
        { name: 'DS', what: 'empreinte de la clé, chez le parent', pick: 'SHA-256 (2)', ok: 'SHA-384 (4)', no: 'SHA-1 (1)' },
        { name: 'DKIM', what: 'signe les messages', pick: 'RSA 2048', ok: 'Ed25519, en plus de RSA', no: 'RSA 1024, SHA-1' },
        { name: 'Questions DNS', what: 'chiffrées jusqu’au résolveur', pick: 'DoH ou DoT', ok: 'DoQ', no: 'Port 53, en clair' },
        { name: 'Courrier', what: 'chiffré entre serveurs', pick: 'TLS exigé par MTA-STS ou DANE', ok: '', no: 'STARTTLS seul' },
      ],
      why: 'Pourquoi le 13 ? Tous les résolveurs doivent savoir le vérifier, et une signature y tient en 64 octets, contre 256 en RSA 2048. Ed25519 est aussi solide, mais un résolveur qui ne le connaît pas voit la zone comme non signée.',
    },
    groups: [
      {
        title: 'Les réponses DNS', sub: 'Que la réponse soit la bonne',
        lines: {
          dnssec: {
            what: 'Signe les réponses : une réponse falsifiée est reconnue et refusée.',
            how: 'La zone signe ses enregistrements, et l’empreinte de sa clé (DS) est déposée chez le parent, signé lui aussi, jusqu’à la racine. DNSSEC ne chiffre rien, mais rend sûres les empreintes publiées dans le DNS : TLSA pour les certificats, SSHFP pour les serveurs SSH.',
            risk: 'Une réponse falsifiée en route, ou glissée dans un cache, passe pour vraie : vos visiteurs ou votre courrier partent ailleurs.',
            pick: 'ECDSA P-256 (algorithme 13), le seul que propose Amazon Route 53, et un DS en SHA-256. Avant de retirer une clé ou de changer d’hébergeur, mettez le DS à jour et attendez un jour ou deux : un DS qui ne correspond plus rend le domaine injoignable.',
          },
          doh: {
            what: 'Chiffrent vos questions jusqu’au résolveur : le réseau ne peut plus les lire.',
            how: 'Les questions passent dans HTTPS (DoH), TLS (DoT) ou QUIC (DoQ) au lieu du port 53, en clair. Cette page utilise DoH.',
            risk: 'Le Wi-Fi ou l’opérateur voit chaque nom que vous demandez, et peut changer la réponse si la zone n’est pas signée.',
            pick: 'Cela se règle sur l’appareil ou dans le navigateur, pas dans la zone. DoH passe presque partout ; DoT a son propre port (853), plus simple à suivre en entreprise. Le résolveur, lui, voit toujours vos questions : choisissez-le bien.',
          },
          caa: {
            what: 'Dit quelles autorités ont le droit d’émettre un certificat pour le domaine.',
            how: 'Avant d’émettre un certificat, une autorité publique doit lire cet enregistrement, et refuser si elle n’y est pas.',
            risk: 'Toute autorité peut émettre un certificat pour votre domaine, y compris à la suite d’une erreur ou d’une fraude chez elle.',
            pick: 'Les autorités que vous utilisez vraiment, et elles seules. Pensez-y avant de changer d’hébergeur : une autorité oubliée ne pourra plus renouveler le certificat.',
          },
          https: {
            what: 'Annonce HTTP/3 au navigateur et, avec ECH, cache le nom du site visité.',
            how: 'Dès la réponse DNS, le navigateur connaît les protocoles du site et, s’il y en a une, la clé ECH qui chiffre le début de la connexion.',
            risk: 'Le site marche, avec un aller-retour de plus au premier accès, et son nom reste lisible sur le réseau.',
            pick: 'C’est l’hébergeur du site (CDN) qui le gère : activez-le s’il le propose. ECH ne cache rien si les questions DNS, elles, partent en clair.',
          },
        },
      },
      {
        title: 'Le courrier qui part', sub: 'Que personne n’écrive à votre place',
        lines: {
          spf: {
            what: 'Liste les serveurs autorisés à envoyer pour le domaine.',
            how: 'Le destinataire compare l’adresse IP de l’expéditeur à cette liste. Il regarde l’adresse de l’enveloppe, pas celle que lit l’utilisateur : c’est DMARC qui relie les deux.',
            risk: 'N’importe quel serveur peut envoyer au nom du domaine sans être repéré.',
            pick: 'Un seul enregistrement, fini par -all ou ~all, et dix requêtes DNS au plus : les include en chaîne comptent aussi.',
          },
          dkim: {
            what: 'Signe chaque message : il vient bien du domaine et n’a pas changé en route.',
            how: 'Le serveur d’envoi signe avec sa clé privée ; la clé publique est dans le DNS, sous un nom libre, le sélecteur. On peut donc avoir une clé par fournisseur, et en changer sans coupure.',
            risk: 'Un message transféré échoue presque toujours à SPF : sans DKIM, plus rien ne prouve d’où il vient.',
            pick: 'RSA 2048 bits. Ed25519 en seconde signature si votre serveur le permet, jamais seul : tous les destinataires ne savent pas le vérifier. Une nouvelle clé au moins une fois par an.',
          },
          dmarc: {
            what: 'Dit quoi faire d’un message qui se fait passer pour vous, et demande des rapports.',
            how: 'Un message passe si SPF ou DKIM réussit pour le domaine affiché dans « De : ». Sinon, la politique s’applique : rien (none), dossier indésirables (quarantine) ou refus (reject).',
            risk: 'Rien ne protège l’adresse que voit le destinataire. Gmail exige d’ailleurs DMARC au-delà de 5 000 messages par jour.',
            pick: 'p=none pendant au moins un mois pour lire les rapports, puis quarantine, puis reject. Restez à quarantine si vos utilisateurs écrivent à des listes de diffusion. L’étiquette pct a quitté la norme en mai 2026 : pour essayer une politique, c’est t=y.',
          },
          bimi: {
            what: 'Affiche votre logo à côté de vos messages.',
            how: 'L’enregistrement donne l’adresse du logo (SVG) et celle de son certificat. Il faut déjà DMARC en quarantine ou reject.',
            risk: 'Aucun risque : c’est de l’image de marque, pas une protection.',
            pick: 'Un certificat VMC (marque déposée) ou CMC (logo déjà utilisé) : Gmail n’affiche rien sans l’un des deux. BIMI n’est pas encore une norme, seulement un projet.',
          },
        },
      },
      {
        title: 'Le courrier qui arrive', sub: 'Qu’il arrive au bon serveur, sans être lu',
        lines: {
          mx: {
            what: 'Donnent les serveurs qui reçoivent le courrier, et le nom de leur adresse IP.',
            how: 'MX liste les serveurs par ordre de préférence. PTR (reverse DNS) fait le chemin inverse, de l’adresse IP au nom : beaucoup de serveurs le vérifient avant d’accepter un message.',
            risk: 'Sans MX, le courrier est tenté à l’adresse du site. Sans PTR, ce que vous envoyez est souvent refusé.',
            pick: 'Un nom de serveur, jamais une adresse IP ni un CNAME. Un domaine sans courrier l’annonce : MX « 0 . », SPF « v=spf1 -all » et DMARC p=reject.',
          },
          sts: {
            what: 'Demande aux expéditeurs de chiffrer jusqu’à vos serveurs, ou de ne pas livrer.',
            how: 'Entre serveurs, le chiffrement (STARTTLS) est proposé, pas exigé : un attaquant peut effacer la proposition. MTA-STS publie en HTTPS une règle claire : TLS avec un certificat valide, sinon pas de livraison.',
            risk: 'Un attaquant placé sur le chemin peut faire passer le courrier en clair, et le lire.',
            pick: 'Le mode testing avec TLS-RPT, puis enforce. DNSSEC n’est pas nécessaire. Changez id à chaque nouvelle règle.',
          },
          dane: {
            what: 'La même garantie que MTA-STS, portée par le DNS signé.',
            how: 'L’empreinte de la clé du serveur de courrier est dans le DNS (TLSA) : l’expéditeur la compare au certificat reçu, sans passer par une autorité.',
            risk: 'Le même risque que sans MTA-STS. L’un des deux suffit ; les deux couvrent plus d’expéditeurs.',
            pick: 'TLSA 3 1 1, l’empreinte SHA-256 de la clé publique. Le domaine et la zone du serveur doivent être signés par DNSSEC. Publiez la nouvelle empreinte avant de changer de clé.',
          },
          tlsrpt: {
            what: 'Vous envoie un rapport quand ce chiffrement échoue.',
            how: 'Les expéditeurs qui suivent MTA-STS ou DANE envoient chaque jour un résumé des échecs à l’adresse indiquée.',
            risk: 'Un certificat expiré arrête une partie de votre courrier sans que vous le sachiez.',
            pick: 'À publier en même temps que MTA-STS ou DANE : une adresse mailto ou https.',
          },
        },
      },
    ],
  },
  en: {
    title: 'What exists to protect a domain',
    lead: 'What each protection is for, what can happen without it, and what to choose.',
    order: 'Where to start: SPF, DKIM and DMARC, then CAA and DNSSEC, then MTA-STS with TLS-RPT.',
    domain: 'example.com', print: 'SHA-256 fingerprint of the key', risk: 'The risk', pick: 'Choose', article: 'Every detail in the article',
    algo: {
      title: 'Signing or encrypting: what to choose',
      lead: 'Signing proves that an answer or a message is genuine. Encrypting keeps others from reading it. DNSSEC and DKIM sign: they hide nothing.',
      head: ['Choose', 'Possible', 'Avoid'],
      rows: [
        { name: 'DNSSEC', what: 'signs the answers', pick: 'ECDSA P-256 (13)', ok: 'Ed25519 (15), RSA 2048 (8)', no: 'SHA-1 (5, 7), RSA/SHA-512 (10)' },
        { name: 'DS', what: 'fingerprint of the key, at the parent', pick: 'SHA-256 (2)', ok: 'SHA-384 (4)', no: 'SHA-1 (1)' },
        { name: 'DKIM', what: 'signs the messages', pick: 'RSA 2048', ok: 'Ed25519, alongside RSA', no: 'RSA 1024, SHA-1' },
        { name: 'DNS questions', what: 'encrypted up to the resolver', pick: 'DoH or DoT', ok: 'DoQ', no: 'Port 53, in clear' },
        { name: 'Mail', what: 'encrypted between servers', pick: 'TLS required by MTA-STS or DANE', ok: '', no: 'STARTTLS alone' },
      ],
      why: 'Why 13? Every resolver must be able to check it, and a signature takes 64 bytes, against 256 with RSA 2048. Ed25519 is just as strong, but a resolver that does not know it sees the zone as unsigned.',
    },
    groups: [
      {
        title: 'DNS answers', sub: 'So that the answer is the right one',
        lines: {
          dnssec: {
            what: 'Signs the answers: a forged one is recognised and refused.',
            how: 'The zone signs its records, and the fingerprint of its key (DS) is lodged with the parent, signed too, all the way up to the root. DNSSEC encrypts nothing, but makes the fingerprints published in the DNS safe: TLSA for certificates, SSHFP for SSH servers.',
            risk: 'An answer forged on the way, or slipped into a cache, passes for genuine: your visitors or your mail go elsewhere.',
            pick: 'ECDSA P-256 (algorithm 13), the only one Amazon Route 53 offers, and a SHA-256 DS. Before removing a key or changing host, update the DS and wait a day or two: a DS that no longer matches makes the domain unreachable.',
          },
          doh: {
            what: 'Encrypt your questions up to the resolver: the network can no longer read them.',
            how: 'Questions travel inside HTTPS (DoH), TLS (DoT) or QUIC (DoQ) instead of port 53, in clear. This page uses DoH.',
            risk: 'The Wi-Fi or the operator sees every name you ask for, and can change the answer if the zone is not signed.',
            pick: 'This is set on the device or in the browser, not in the zone. DoH gets through almost everywhere; DoT has a port of its own (853), easier to follow in a company. The resolver itself still sees your questions: choose it well.',
          },
          caa: {
            what: 'Says which authorities may issue a certificate for the domain.',
            how: 'Before issuing a certificate, a public authority has to read this record, and refuse if it is not listed.',
            risk: 'Any authority can issue a certificate for your domain, including after a mistake or a fraud on its side.',
            pick: 'The authorities you really use, and only those. Think of it before changing host: a forgotten authority can no longer renew the certificate.',
          },
          https: {
            what: 'Announces HTTP/3 to the browser and, with ECH, hides the name of the site visited.',
            how: 'From the DNS answer on, the browser knows the protocols of the site and, if there is one, the ECH key that encrypts the start of the connection.',
            risk: 'The site works, with one more round trip on first access, and its name stays readable on the network.',
            pick: 'The host of the site (CDN) manages it: turn it on if it is offered. ECH hides nothing when the DNS questions themselves leave in clear.',
          },
        },
      },
      {
        title: 'Mail you send', sub: 'So that nobody writes in your place',
        lines: {
          spf: {
            what: 'Lists the servers allowed to send for the domain.',
            how: 'The receiver compares the IP address of the sender with this list. It looks at the envelope address, not the one people read: DMARC links the two.',
            risk: 'Any server can send in the name of the domain without being noticed.',
            pick: 'A single record, ending with -all or ~all, and ten DNS lookups at most: chained includes count too.',
          },
          dkim: {
            what: 'Signs each message: it does come from the domain and has not changed on the way.',
            how: 'The sending server signs with its private key; the public key is in the DNS, under a name of your choice, the selector. So each provider can have its own key, replaced without interruption.',
            risk: 'A forwarded message almost always fails SPF: without DKIM, nothing proves where it comes from any more.',
            pick: 'RSA 2048 bits. Ed25519 as a second signature if your server allows it, never alone: not every receiver can check it. A new key at least once a year.',
          },
          dmarc: {
            what: 'Says what to do with a message that pretends to be yours, and asks for reports.',
            how: 'A message passes if SPF or DKIM succeeds for the domain shown in "From:". Otherwise the policy applies: nothing (none), spam folder (quarantine) or refusal (reject).',
            risk: 'Nothing protects the address the receiver sees. Gmail requires DMARC anyway above 5,000 messages a day.',
            pick: 'p=none for at least a month to read the reports, then quarantine, then reject. Stay at quarantine if your users write to mailing lists. The pct tag left the standard in May 2026: to try a policy, use t=y.',
          },
          bimi: {
            what: 'Shows your logo next to your messages.',
            how: 'The record gives the address of the logo (SVG) and of its certificate. DMARC must already be at quarantine or reject.',
            risk: 'No risk: this is branding, not protection.',
            pick: 'A VMC (registered trademark) or CMC (logo already in use) certificate: Gmail shows nothing without one of them. BIMI is not a standard yet, only a draft.',
          },
        },
      },
      {
        title: 'Mail you receive', sub: 'So that it reaches the right server, unread',
        lines: {
          mx: {
            what: 'Give the servers that receive the mail, and the name of their IP address.',
            how: 'MX lists the servers in order of preference. PTR (reverse DNS) goes the other way, from the IP address to the name: many servers check it before accepting a message.',
            risk: 'Without MX, mail is tried at the address of the website. Without PTR, what you send is often refused.',
            pick: 'The name of a server, never an IP address or a CNAME. A domain without mail says so: MX "0 .", SPF "v=spf1 -all" and DMARC p=reject.',
          },
          sts: {
            what: 'Asks senders to encrypt up to your servers, or not to deliver.',
            how: 'Between servers, encryption (STARTTLS) is offered, not required: an attacker can erase the offer. MTA-STS publishes a clear rule over HTTPS: TLS with a valid certificate, otherwise no delivery.',
            risk: 'An attacker on the path can make the mail travel in clear, and read it.',
            pick: 'testing mode with TLS-RPT, then enforce. DNSSEC is not needed. Change id with every new rule.',
          },
          dane: {
            what: 'The same guarantee as MTA-STS, carried by the signed DNS.',
            how: 'The fingerprint of the mail server’s key is in the DNS (TLSA): the sender compares it with the certificate received, without any authority.',
            risk: 'The same risk as without MTA-STS. One of them is enough; both together cover more senders.',
            pick: 'TLSA 3 1 1, the SHA-256 fingerprint of the public key. The domain and the zone of the server must be signed with DNSSEC. Publish the new fingerprint before changing key.',
          },
          tlsrpt: {
            what: 'Sends you a report when this encryption fails.',
            how: 'Senders that follow MTA-STS or DANE send a daily summary of the failures to the address given.',
            risk: 'An expired certificate stops part of your mail without you knowing.',
            pick: 'To publish together with MTA-STS or DANE: a mailto or https address.',
          },
        },
      },
    ],
  },
  es: {
    title: 'Lo que existe para proteger un dominio',
    lead: 'Para qué sirve cada protección, qué puede pasar sin ella y qué elegir.',
    order: 'Por dónde empezar: SPF, DKIM y DMARC; luego CAA y DNSSEC; después MTA-STS con TLS-RPT.',
    domain: 'ejemplo.es', print: 'huella SHA-256 de la clave', risk: 'El riesgo', pick: 'Elegir', article: 'Todo el detalle en el artículo',
    algo: {
      title: 'Firmar o cifrar: qué elegir',
      lead: 'Firmar prueba que una respuesta o un mensaje es auténtico. Cifrar impide leerlo. DNSSEC y DKIM firman: no ocultan nada.',
      head: ['Elegir', 'Posible', 'Evitar'],
      rows: [
        { name: 'DNSSEC', what: 'firma las respuestas', pick: 'ECDSA P-256 (13)', ok: 'Ed25519 (15), RSA 2048 (8)', no: 'SHA-1 (5, 7), RSA/SHA-512 (10)' },
        { name: 'DS', what: 'huella de la clave, en el padre', pick: 'SHA-256 (2)', ok: 'SHA-384 (4)', no: 'SHA-1 (1)' },
        { name: 'DKIM', what: 'firma los mensajes', pick: 'RSA 2048', ok: 'Ed25519, además de RSA', no: 'RSA 1024, SHA-1' },
        { name: 'Preguntas DNS', what: 'cifradas hasta el resolutor', pick: 'DoH o DoT', ok: 'DoQ', no: 'Puerto 53, en claro' },
        { name: 'Correo', what: 'cifrado entre servidores', pick: 'TLS exigido por MTA-STS o DANE', ok: '', no: 'STARTTLS solo' },
      ],
      why: '¿Por qué el 13? Todos los resolutores deben saber comprobarlo, y una firma ocupa 64 bytes, frente a 256 con RSA 2048. Ed25519 es igual de sólido, pero un resolutor que no lo conoce ve la zona como no firmada.',
    },
    groups: [
      {
        title: 'Las respuestas DNS', sub: 'Que la respuesta sea la correcta',
        lines: {
          dnssec: {
            what: 'Firma las respuestas: una respuesta falsificada se reconoce y se rechaza.',
            how: 'La zona firma sus registros, y la huella de su clave (DS) se deposita en el padre, también firmado, hasta la raíz. DNSSEC no cifra nada, pero hace seguras las huellas publicadas en el DNS: TLSA para los certificados, SSHFP para los servidores SSH.',
            risk: 'Una respuesta falsificada por el camino, o colada en una caché, pasa por verdadera: sus visitantes o su correo van a otro sitio.',
            pick: 'ECDSA P-256 (algoritmo 13), el único que ofrece Amazon Route 53, y un DS en SHA-256. Antes de quitar una clave o de cambiar de alojador, actualice el DS y espere uno o dos días: un DS que ya no corresponde deja el dominio inaccesible.',
          },
          doh: {
            what: 'Cifran sus preguntas hasta el resolutor: la red ya no puede leerlas.',
            how: 'Las preguntas viajan dentro de HTTPS (DoH), TLS (DoT) o QUIC (DoQ) en lugar del puerto 53, en claro. Esta página usa DoH.',
            risk: 'La Wi-Fi o el operador ve cada nombre que usted pide, y puede cambiar la respuesta si la zona no está firmada.',
            pick: 'Se ajusta en el dispositivo o en el navegador, no en la zona. DoH pasa casi en todas partes; DoT tiene su propio puerto (853), más fácil de seguir en una empresa. El resolutor, en cambio, siempre ve sus preguntas: elíjalo bien.',
          },
          caa: {
            what: 'Dice qué autoridades pueden emitir un certificado para el dominio.',
            how: 'Antes de emitir un certificado, una autoridad pública debe leer este registro, y negarse si no figura en él.',
            risk: 'Cualquier autoridad puede emitir un certificado para su dominio, incluso tras un error o un fraude en ella.',
            pick: 'Las autoridades que usa de verdad, y solo esas. Piense en ello antes de cambiar de alojador: una autoridad olvidada ya no podrá renovar el certificado.',
          },
          https: {
            what: 'Anuncia HTTP/3 al navegador y, con ECH, oculta el nombre del sitio visitado.',
            how: 'Desde la respuesta DNS, el navegador conoce los protocolos del sitio y, si la hay, la clave ECH que cifra el inicio de la conexión.',
            risk: 'El sitio funciona, con una ida y vuelta más en el primer acceso, y su nombre sigue legible en la red.',
            pick: 'Lo gestiona el alojador del sitio (CDN): actívelo si lo ofrece. ECH no oculta nada si las preguntas DNS salen en claro.',
          },
        },
      },
      {
        title: 'El correo que sale', sub: 'Que nadie escriba en su lugar',
        lines: {
          spf: {
            what: 'Lista los servidores autorizados a enviar por el dominio.',
            how: 'El destinatario compara la dirección IP del remitente con esta lista. Mira la dirección del sobre, no la que lee el usuario: es DMARC quien une las dos.',
            risk: 'Cualquier servidor puede enviar en nombre del dominio sin ser detectado.',
            pick: 'Un solo registro, terminado en -all o ~all, y diez consultas DNS como máximo: los include en cadena también cuentan.',
          },
          dkim: {
            what: 'Firma cada mensaje: viene del dominio y no ha cambiado por el camino.',
            how: 'El servidor de envío firma con su clave privada; la clave pública está en el DNS, con un nombre libre, el selector. Así cada proveedor puede tener su clave, y cambiarla sin cortes.',
            risk: 'Un mensaje reenviado casi siempre falla en SPF: sin DKIM, ya nada prueba de dónde viene.',
            pick: 'RSA 2048 bits. Ed25519 como segunda firma si su servidor lo permite, nunca solo: no todos los destinatarios saben comprobarlo. Una clave nueva al menos una vez al año.',
          },
          dmarc: {
            what: 'Dice qué hacer con un mensaje que se hace pasar por usted, y pide informes.',
            how: 'Un mensaje pasa si SPF o DKIM acierta para el dominio que aparece en «De:». Si no, se aplica la política: nada (none), carpeta de spam (quarantine) o rechazo (reject).',
            risk: 'Nada protege la dirección que ve el destinatario. Gmail exige además DMARC por encima de 5000 mensajes al día.',
            pick: 'p=none al menos un mes para leer los informes, luego quarantine y luego reject. Quédese en quarantine si sus usuarios escriben a listas de correo. La etiqueta pct dejó la norma en mayo de 2026: para probar una política, es t=y.',
          },
          bimi: {
            what: 'Muestra su logotipo junto a sus mensajes.',
            how: 'El registro da la dirección del logotipo (SVG) y la de su certificado. Hace falta tener ya DMARC en quarantine o reject.',
            risk: 'Ningún riesgo: es imagen de marca, no una protección.',
            pick: 'Un certificado VMC (marca registrada) o CMC (logotipo ya en uso): Gmail no muestra nada sin uno de los dos. BIMI aún no es una norma, solo un proyecto.',
          },
        },
      },
      {
        title: 'El correo que llega', sub: 'Que llegue al servidor correcto, sin ser leído',
        lines: {
          mx: {
            what: 'Dan los servidores que reciben el correo, y el nombre de su dirección IP.',
            how: 'MX lista los servidores por orden de preferencia. PTR (DNS inverso) hace el camino contrario, de la dirección IP al nombre: muchos servidores lo comprueban antes de aceptar un mensaje.',
            risk: 'Sin MX, el correo se intenta en la dirección del sitio web. Sin PTR, lo que usted envía se rechaza a menudo.',
            pick: 'El nombre de un servidor, nunca una dirección IP ni un CNAME. Un dominio sin correo lo anuncia: MX «0 .», SPF «v=spf1 -all» y DMARC p=reject.',
          },
          sts: {
            what: 'Pide a los remitentes que cifren hasta sus servidores, o que no entreguen.',
            how: 'Entre servidores, el cifrado (STARTTLS) se propone, no se exige: un atacante puede borrar la propuesta. MTA-STS publica por HTTPS una regla clara: TLS con un certificado válido; si no, no hay entrega.',
            risk: 'Un atacante situado en el camino puede hacer pasar el correo en claro, y leerlo.',
            pick: 'El modo testing con TLS-RPT, luego enforce. No hace falta DNSSEC. Cambie id con cada regla nueva.',
          },
          dane: {
            what: 'La misma garantía que MTA-STS, llevada por el DNS firmado.',
            how: 'La huella de la clave del servidor de correo está en el DNS (TLSA): el remitente la compara con el certificado recibido, sin pasar por una autoridad.',
            risk: 'El mismo riesgo que sin MTA-STS. Uno de los dos basta; los dos juntos cubren más remitentes.',
            pick: 'TLSA 3 1 1, la huella SHA-256 de la clave pública. El dominio y la zona del servidor deben estar firmados con DNSSEC. Publique la huella nueva antes de cambiar de clave.',
          },
          tlsrpt: {
            what: 'Le envía un informe cuando este cifrado falla.',
            how: 'Los remitentes que siguen MTA-STS o DANE envían cada día un resumen de los fallos a la dirección indicada.',
            risk: 'Un certificado caducado detiene parte de su correo sin que usted lo sepa.',
            pick: 'Para publicar a la vez que MTA-STS o DANE: una dirección mailto o https.',
          },
        },
      },
    ],
  },
};

// ── the analysed domain ──
/** the few words the page's script needs: kept apart from the texts above, which stay in the page itself */
export const GUIDE_WORDS = {
  fr: {
    states: { ok: 'en place', part: 'publié', warn: 'à améliorer', crit: 'à corriger', none: 'absent', unseen: 'non trouvé' },
    seen: 'État relevé sur {d}', on: 'Sur {d}', tab: 'Ouvrir l’onglet {t}', about: '{t} : à quoi ça sert, quoi choisir', which: 'Quel algorithme choisir ?', algo: 'Algorithme de {z} :',
    unsigned: '{z} n’est pas signé. Pour le signer : ECDSA P-256 (13), le choix conseillé aujourd’hui.',
  },
  en: {
    states: { ok: 'in place', part: 'published', warn: 'to improve', crit: 'to fix', none: 'absent', unseen: 'not found' },
    seen: 'State read on {d}', on: 'On {d}', tab: 'Open the {t} tab', about: '{t}: what it is for, what to choose', which: 'Which algorithm to choose?', algo: 'Algorithm of {z}:',
    unsigned: '{z} is not signed. To sign it: ECDSA P-256 (13), the advised choice today.',
  },
  es: {
    states: { ok: 'activo', part: 'publicado', warn: 'por mejorar', crit: 'por corregir', none: 'ausente', unseen: 'no encontrado' },
    seen: 'Estado visto en {d}', on: 'En {d}', tab: 'Abrir la pestaña {t}', about: '{t}: para qué sirve, qué elegir', which: '¿Qué algoritmo elegir?', algo: 'Algoritmo de {z}:',
    unsigned: '{z} no está firmado. Para firmarlo: ECDSA P-256 (13), la opción aconsejada hoy.',
  },
} satisfies Record<Lang, unknown>;
export type State = keyof typeof GUIDE_WORDS.fr.states;

/** the line of the guide a finding belongs to */
export function topicOf(f: Pick<Finding, 'cat' | 'code'>): Topic | null {
  if (/^(dnssec|spf|dkim|dmarc|bimi|dane)$/.test(f.cat)) return f.cat as Topic;
  const own = /^(caa|https|sts|tlsrpt|mx)-/.exec(f.code)?.[1];
  return (own as Topic) ?? null;
}
/** where the domain stands on one line of the guide; null when the report says nothing about it */
export function stateOf(t: Topic, findings: Finding[]): State | null {
  const own = findings.filter((f) => topicOf(f) === t);
  if (!own.length) return t === 'https' && findings.some((f) => f.cat === 'soa' && f.code !== 'soa-missing') ? 'none' : null;
  const has = (...codes: string[]) => own.some((f) => codes.includes(f.code));
  if (has('dkim-none')) return 'unseen';
  if (has('dnssec-insecure', `${t}-none`)) return 'none';
  if (own.some((f) => f.sev === 'crit')) return 'crit';
  if (own.some((f) => f.sev === 'warn')) return 'warn';
  return has('sts-unverified', 'sts-testing', 'sts-mode-none', 'dane-unverified') ? 'part' : 'ok';
}

/** what to think of the algorithm that signs a zone */
export function algAdvice(lang: Lang, alg: number, bits: number): string {
  const T = {
    fr: {
      best: 'Le choix conseillé aujourd’hui : tous les résolveurs doivent savoir le vérifier, et les réponses restent courtes.',
      ed: 'Conseillé aussi, avec les clés les plus courtes. Un résolveur ancien qui ne le connaît pas voit la zone comme non signée.',
      rsa: 'Toujours conseillé, avec des réponses plus lourdes que l’algorithme 13.',
      short: 'Clé de {b} bits : trop courte pour durer. Passez à ECDSA P-256 (13).',
      sha512: 'Déconseillé pour signer (RFC 9904). Passez à ECDSA P-256 (13).',
      rare: 'Solide, mais moins répandu que le 13, sans gain en pratique.',
      out: 'À quitter : interdit pour signer (RFC 9904 et 9905). Passez à ECDSA P-256 (13).',
      other: 'Peu répandu : beaucoup de résolveurs voient la zone comme non signée.',
    },
    en: {
      best: 'The advised choice today: every resolver must be able to check it, and the answers stay short.',
      ed: 'Advised too, with the shortest keys. An old resolver that does not know it sees the zone as unsigned.',
      rsa: 'Still advised, with heavier answers than algorithm 13.',
      short: '{b}-bit key: too short to last. Move to ECDSA P-256 (13).',
      sha512: 'Not recommended for signing (RFC 9904). Move to ECDSA P-256 (13).',
      rare: 'Strong, but less common than 13, with no gain in practice.',
      out: 'To leave: banned for signing (RFC 9904 and 9905). Move to ECDSA P-256 (13).',
      other: 'Uncommon: many resolvers see the zone as unsigned.',
    },
    es: {
      best: 'La opción aconsejada hoy: todos los resolutores deben saber comprobarlo, y las respuestas siguen siendo cortas.',
      ed: 'También aconsejado, con las claves más cortas. Un resolutor antiguo que no lo conoce ve la zona como no firmada.',
      rsa: 'Sigue aconsejado, con respuestas más pesadas que el algoritmo 13.',
      short: 'Clave de {b} bits: demasiado corta para durar. Pase a ECDSA P-256 (13).',
      sha512: 'Desaconsejado para firmar (RFC 9904). Pase a ECDSA P-256 (13).',
      rare: 'Sólido, pero menos extendido que el 13, sin ventaja en la práctica.',
      out: 'Hay que dejarlo: prohibido para firmar (RFC 9904 y 9905). Pase a ECDSA P-256 (13).',
      other: 'Poco extendido: muchos resolutores ven la zona como no firmada.',
    },
  }[lang];
  if (alg === 13) return T.best;
  if (alg === 15) return T.ed;
  if (alg === 8) return bits && bits < 2048 ? T.short.replace('{b}', String(bits)) : T.rsa;
  if (alg === 10) return T.sha512;
  if (alg === 14 || alg === 16) return T.rare;
  return [1, 3, 5, 6, 7, 12].includes(alg) ? T.out : T.other;
}
