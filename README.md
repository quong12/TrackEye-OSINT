# TrackEye OSINT

Poste de travail OSINT (renseignement en sources ouvertes) qui tourne en local, en noir et blanc, avec l'œil ASCII de TrackEye qui suit la souris depuis le coin de l'écran.

Fonctionne sous **Windows** et **Linux** (et macOS), avec Python 3.10 ou plus récent.

## Installation

```
pip install -r requirements.txt
```

## Lancement

| Système | Commande |
|---|---|
| Windows | double-clic sur `start.bat`, ou `python osint.py` |
| Linux / macOS | `chmod +x start.sh` puis `./start.sh`, ou `python3 osint.py` |

L'interface s'ouvre dans une fenêtre sans barre d'adresse (Edge, Chrome, Chromium ou Brave, selon ce qui est installé). Sans navigateur Chromium, elle s'ouvre dans le navigateur par défaut. **F11** passe en plein écran. Fermer la fenêtre arrête l'application.

Options :

```
python osint.py --fullscreen   ouvre directement en plein écran
python osint.py --browser      ouvre dans le navigateur habituel
python osint.py --no-eye       sans l'œil (pygame n'est alors plus nécessaire)
python osint.py --no-window    serveur seul, l'adresse s'affiche dans le terminal
```

## Modules

| Module | Ce qu'il fait | Sources |
|---|---|---|
| **Deep Search** | **le point d'entrée** : un pseudo ou un email, et TrackEye mène l'enquête. Scan complet du point de départ, puis **rebonds automatiques** : chaque pseudo et chaque email **lu sur un profil** (jamais une piste devinée) est scanné à son tour, vague après vague (1 à 3 niveaux, budget limité). Ensuite, **corrélation d'identité** : les comptes qui partagent des indices sont regroupés en *identités probables*, chaque indice affiché avec son poids (lien de l'un vers l'autre +5, même photo de profil comparée par empreinte perceptuelle +4, même nom affiché +2, bio quasi identique +2, même lieu +1, même pseudo +1). Les **conflits** (deux noms, deux villes dans un même groupe) sont signalés. **Chronologie des comptes** (dates lues, ou calculées depuis les identifiants Discord, X et TikTok). **Captures de preuve** : capture d'écran des profils principaux par votre navigateur (sans session, profil vide), rangée dans le dossier avec son SHA-256 | tous les modules ci-dessous, votre navigateur en mode headless |
| **Username** | cherche le pseudo sur des milliers de sites, **lit les profils trouvés** (nom, ville, pays, langue, date de création, bio, avatar, liens, autres pseudos), vérifie les comptes douteux, retrouve **Instagram, Facebook, Threads, LinkedIn et Reddit** par l'index Google puis, s'il ne les connaît pas, en **affichant la page dans votre navigateur** (headless, profil vide) : la page brute est la même qu'un compte existe ou non, la page affichée ne l'est pas, affiche un tableau **Major platforms** (trouvé / absent / impossible à vérifier, jamais « absent » quand la vérification n'a pas pu se faire), cherche dans les archives et les logs d'infostealers, propose les variantes du pseudo. Profondeur réglable : quick (500 sites), deep (1500), full (tous) | **Maigret**, **Sherlock**, **WhatsMyName**, index Google (Serper) ou Brave, 21 extracteurs de profils (GitHub, TikTok, Instagram via Linktree, Telegram, X, YouTube, Snapchat, Twitch, Steam, Roblox, Duolingo…), Wayback Machine, Hudson Rock |
| **Person** | à partir d'un **prénom et d'un nom**, plus si possible le **pays**, la ville et des **chiffres** (année de naissance, âge, département…), retrouve même les pseudos qui ne ressemblent pas au nom (`jean_jcq22` pour Jean Jacques) : recherche des noms affichés (« Jean Jacques », ou « Jean » + 🇫🇷 / « France » sur TikTok et Instagram), essai des abréviations sur TikTok (`jcq`, `jacq`, `jj`… + chiffres), puis classement de chaque compte trouvé (nom affiché, abréviation dans le pseudo, drapeau, pays du compte TikTok, ville dans la bio). Teste aussi les adresses mail probables, GitHub, et ouvre les annuaires | moteurs de recherche, TikTok, profils, Gravatar, GitHub, annuaires |
| **Email** | serveurs mail, Gravatar, comptes GitHub liés aux commits, mentions web. Avec les *sources sensibles* activées : fuites de données (noms des fuites seulement), logs d'infostealers et sites où l'adresse est inscrite (sans envoyer d'email) | DNS, Gravatar, GitHub, LeakCheck, Hudson Rock, **Holehe**, **user-scanner** |
| **Phone** | pays, type de ligne, opérateur, mentions sur le web sous tous les formats, annuaires inversés par pays (Norvège, France, Suède…), signalements d'arnaque | libphonenumber, 1881, Tellows… |
| **Wallet** | trace un portefeuille crypto : solde, historique, contreparties, et surtout les **exchanges** dans le circuit de l'argent (ce sont eux que la police peut réquisitionner) | Bitcoin, Ethereum, Base, Polygon, Arbitrum, TRON (USDT) |
| **Photo** | métadonnées EXIF, position GPS sur une carte, analyse ELA des retouches | Pillow, Nominatim |
| **Domain** | âge du domaine (**alerte si moins d'un an**), propriétaire, certificats, identifiants de tracking partagés avec d'autres sites, portefeuilles et contacts publiés sur la page, historique Wayback, captures urlscan, autres sites sur le même serveur | DNS-over-HTTPS, RDAP, crt.sh, urlscan, HackerTarget |
| **IP** | géolocalisation, fournisseur, propriétaire du réseau, DNS inverse | ip-api.com, RDAP |
| **Dorks** | lance toutes les requêtes avancées (profils, signalements d'arnaque, documents, contacts, pastebins) et range les résultats par catégorie | moteur de recherche (voir plus bas) |
| **Framework** | arbre des outils OSINT, dont une branche **Report a scam** (police norvégienne, Økokrim, Pharos, IC3, Action Fraud, Chainabuse) | — |
| **Case** | graphe du dossier courant (cliquer sur un nœud montre sa provenance ou relance une recherche), vue **Dossier** en liste, et case **Brain** : le dossier en cerveau 3D (cibles au centre, un lobe par type de trouvaille, on le fait tourner à la souris) | — |

La fiche **Identity** en haut des résultats regroupe tout ce qui a été trouvé par champ. Une valeur vue sur plusieurs sites est mise en évidence (×2, ×3…) : c'est la plus fiable.

Le champ de la page d'accueil reconnaît tout seul ce qu'on tape (pseudo, prénom + nom, email, téléphone, portefeuille, domaine, IP) et lance le bon module. Un pseudo ou un email lance une **Deep Search**.

## Dossiers d'enquête

Chaque scan est enregistré au fur et à mesure dans le **dossier courant** (sélecteur dans la vue **Case**, bouton *+ New case* pour en ouvrir un autre). Les dossiers sont gardés dans une base SQLite, `~/.trackeye-osint/cases.db`, et survivent à la fermeture de l'application.

- **Provenance de chaque élément** : ce qui a été vu, où (source + lien), par quel scan, à quelle heure (UTC), et avec quel statut : *observed* (lu sur une source), *lead* (piste calculée), *input* (tapé par vous), *legacy* (importé de l'ancien dossier du navigateur, sans provenance).
- **Relations orientées** (cible → trouvaille), avec les observations qui les justifient. Dans **Dossier**, on peut les confirmer ou les rejeter : une raison est toujours demandée et reste dans la chronologie.
- **Pièces jointes** : *Attach a file* garde l'original intact, identifié par son SHA-256 (deux fichiers du même nom restent distincts). Les photos analysées y sont ajoutées automatiquement.
- **Notes** et **chronologie** complète du dossier.
- **Export report** : rapport HTML (faits observés, hypothèses ouvertes, décisions, pièces jointes, chronologie) + **archive `.zip`** du dossier avec les fichiers originaux. Sur un autre ordinateur, *Import a case export* recrée le dossier et vérifie chaque fichier par son SHA-256 (une archive modifiée est refusée).
- **Version expurgée** : masque au choix emails/téléphones, noms, liens, montants et noms de fichiers. Elle ne contient jamais l'image du graphe (ses libellés ne sont pas masqués), ni l'archive. Avec « noms masqués », les notes, les raisons des décisions et le nom du dossier sont retirés en entier : un nom tapé librement ne peut pas être détecté de façon fiable. Le bouton **Preview** montre exactement ce qui sera exporté.
- L'ancien dossier gardé dans le navigateur est proposé à l'import une seule fois, dans un dossier séparé marqué *legacy*.

## Sources communautaires

- **WhatsMyName** (https://github.com/WebBreacher/WhatsMyName, © Micah Hoffman et contributeurs, licence CC BY-SA 4.0) : environ 580 sites vérifiés chacun par deux marqueurs (code de réponse **et** texte de la page), donc très peu de faux positifs (zéro sur un pseudo inventé lors de nos essais). La liste est téléchargée depuis son dépôt officiel et gardée dans `~/.trackeye-osint/wmn-data.json` (mise à jour une fois par jour) ; elle n'est pas fournie avec TrackEye. Les sites que la liste signale derrière un service anti-robot ne sont pas sondés : ils sont proposés en liens à vérifier à la main.
- **Holehe** : les sondes partent 8 par 8 ; seuls les vrais « trop de requêtes » sont réessayés plus lentement. Les sites derrière un mur anti-robot, sans réponse ou dont la sonde ne fonctionne plus sont comptés à part, jamais comme « non inscrit », et les premiers sont proposés en liens à vérifier à la main.
- **user-scanner** : Holehe n'est plus maintenu (dernière version 2023) et beaucoup de ses sondes ne comprennent plus les sites. [user-scanner](https://github.com/kaifcodec/user-scanner), maintenu, teste l'adresse sur ~170 autres sites (formulaires d'inscription ou de connexion), 25 à la fois et en même temps que Holehe (le scan dure le temps du plus lent, pas la somme), 20 s max par site, chaque site dans son propre fil (un module bloqué ne fait plus expirer les autres), avec la même seconde passe pour les « trop de requêtes ». Ses modules « bruyants » (ceux qui feraient envoyer un email à la cible) ne sont jamais lancés. Un site trouvé par les deux outils n'est compté qu'une fois.

TrackEye ne contourne aucune protection (pas de rotation d'adresses IP, pas d'imitation de navigateur pour tromper un anti-robot, pas de résolution de captcha) : un site qui refuse les scripts est signalé comme non vérifié.

## Clé de recherche web (gratuite, fortement conseillée)

Google, Bing et DuckDuckGo bloquent les recherches automatiques. Sans clé, les parties « web » (mentions, dorks, recherche de personne) reviennent souvent vides et s'ouvrent à la place dans le navigateur. Avec une clé gratuite, les résultats arrivent directement dans l'application.

Dans l'application : bouton **Settings** en haut, puis coller une des deux clés :

- **Brave Search API** : https://api-dashboard.search.brave.com/register (2000 requêtes par mois gratuites)
- **Serper.dev** (résultats Google) : https://serper.dev/signup (2500 requêtes offertes)

Sans clé, Instagram, Facebook, Threads, LinkedIn et Reddit sont marqués « impossible à vérifier ». Avec une clé, un pseudo coûte au plus 10 requêtes (2 par réseau, la seconde seulement si la première ne trouve rien).

Les clés restent sur l'ordinateur, dans `~/.trackeye-osint/config.json`.

## Victime d'une arnaque ?

1. Garder toutes les preuves : captures, pseudos, numéros, adresses de portefeuille, identifiants de transaction.
2. Dans **Wallet**, l'adresse où l'argent est parti : si un exchange (Binance, Coinbase, Kraken…) apparaît dans le circuit, il connaît l'identité de son client.
3. Porter plainte (branche *Report a scam* du Framework) en donnant ces éléments : seule la police peut obtenir l'identité auprès de l'exchange ou de l'opérateur.

## Sécurité, confidentialité et fiabilité

- **Serveur local verrouillé** : il n'écoute que sur 127.0.0.1, refuse tout nom d'hôte étranger (protection contre le DNS rebinding) et exige un cookie de session tiré au hasard à chaque lancement pour toutes les routes de données. Les autres sites web ne peuvent donc pas l'interroger, et les requêtes d'écriture venant d'une autre origine sont refusées.
- **Sources sensibles désactivées par défaut** (Settings) : index de fuites et d'infostealers, sondes Holehe et user-scanner, test des adresses mail devinées. À activer seulement avec une raison légitime. Même activées, l'appli n'affiche jamais de mot de passe.
- **Ce qui part sur Internet est visible et choisi** : le module Domain ne visite le site que si on coche *visit the site* (le site voit alors votre IP). Les avatars, captures et cartes restent des boutons tant qu'on ne les charge pas, sauf réglage contraire. Une photo n'est plus envoyée à un service de géocodage. Plus de polices ni d'icônes chargées depuis Google. La bibliothèque de cartes (Leaflet) n'est chargée qu'au moment d'afficher une carte : depuis `osint_app/web/vendor/leaflet/` si on y place `leaflet.js` et `leaflet.css` (fonctionnement 100 % local), sinon depuis unpkg, vérifiée par son empreinte.
- **Résultats honnêtes** : « ✓ » veut dire que la page de profil a été lue, pas qu'on sait qui tient le compte. Deux moteurs qui trouvent la même page ne comptent pas comme une confirmation (même adresse, même test) : seul le pseudo lu sur la page confirme. Les candidats de Person sont des **pistes** classées, pas des identifications. Une valeur ne compte comme vue deux fois que si deux sites différents l'affichent. Une source bloquée ou limitée est signalée comme « INCOMPLETE » au lieu de passer pour un résultat vide.
- **Crypto exacte** : montants en entiers par actif, un jeton étant identifié par son réseau et l'adresse complète de son contrat (deux jetons au même symbole ne sont jamais additionnés), identifiants de transaction complets, étiquettes d'explorateur présentées comme telles et pas comme le propriétaire.
- **Identités probables, pas identifications** : un groupe de comptes de la Deep Search est une hypothèse avec ses indices et ses conflits, présentée comme telle dans l'interface et dans le rapport (section *Probable identities*). Les captures de preuve ont leur propre section (*Evidence captures*) et sont dans les pièces jointes avec le même SHA-256.
- **Rapports inertes** : générés par le serveur à partir des données du dossier, sans aucun script ni chargement distant, noms uniques. Ils ne s'ouvrent que si on le demande.

Tests (hors réseau, bibliothèque standard) :

```
python -m unittest discover -s tests -v
```

## Comment c'est construit

```
osint.py              lanceur : vérifie les dépendances, démarre le serveur, ouvre la fenêtre
trackEye.py           l'œil ASCII (copie du projet TrackEye)
osint_app/
  server.py           serveur HTTP local (127.0.0.1 seulement) + API JSON
  jobs.py             chaque scan tourne dans un thread, les résultats arrivent en direct (Server-Sent Events)
  eye.py              calcule l'œil et l'envoie à la page en flux MJPEG (30 images/s)
  identity.py         corrélation d'identité : indices pondérés, empreinte des photos de profil, groupes, conflits, chronologie
  idtime.py           dates de création calculées depuis les identifiants Discord, X et TikTok
  capture.py          navigateur local en headless (profil vide) : captures de preuve et pages affichées
  browser.py          trouve Edge, Chrome, Brave ou Chromium
  net.py              requêtes HTTP, DNS-over-HTTPS, recherche web (Brave / Serper), extraction d'indices
  scans/              deep (Deep Search : rebonds + corrélation + captures), indexed (Instagram, Facebook, Threads,
                      LinkedIn, Reddit), username (Maigret + Sherlock), profiles (extracteurs), person, email (Holehe + user-scanner),
                      phone, crypto, dorks, photo, network (domaine + IP)
  web/                l'interface : index.html, style.css, app.js, graph.js, framework.js, fx.js
```

L'interface est une page web servie en local. Rien n'est accessible depuis un autre ordinateur. Elle a besoin d'internet pour interroger les sites, et aussi pour charger les polices et la carte.

## Usage

Uniquement des sources publiques, et seulement sur des cibles qu'on a le droit d'étudier (soi-même, un exercice, une cible consentante). Ce que l'outil trouve, ce sont des pistes et pas des preuves : un compte au même pseudo n'appartient pas forcément à la même personne.

## Licence

[MIT](LICENSE).
