# THE HOOD — Boutique E-Commerce Streetwear & Audio

Site e-commerce complet, responsive et sécurisé pour **THE HOOD** : thème beige minimaliste (`#F5F0E6`, `#FAF7F2`, `#D4C4B0`, `#1E1E1E`, `#2C2825`), logo SVG intégré dans l'en-tête et en filigrane subtil d'arrière-plan, catalogue filtrable en **FCFA**, panier interactif avec confirmation **WhatsApp / Email** et espace administrateur `/admin`.

---

## Structure du projet

```text
.
├── server.ts               # Serveur Express, API REST, sécurité (Helmet, JWT, Rate Limit, Multer)
├── database/
│   ├── db.js               # Connexion SQLite (better-sqlite3), schéma et initialisation auto
│   └── the_hood.db         # Base SQLite créée automatiquement au premier lancement
├── public/
│   ├── index.html          # Boutique client (HTML5 sémantique)
│   ├── admin.html          # Espace administrateur protégé (/admin)
│   ├── assets/
│   │   └── logo.svg        # Logo vectoriel minimaliste THE HOOD
│   ├── css/
│   │   └── style.css       # Feuille de style CSS3 responsive & thème beige
│   └── js/
│       ├── store.js        # Logique boutique, filtres, recherche, panier & commande (Vanilla JS)
│       └── admin.js        # Logique tableau de bord administrateur (Vanilla JS)
├── uploads/                # Images produits téléversées localement (formats validés)
├── .env.example            # Modèle des variables d'environnement
├── package.json            # Scripts et dépendances Node.js
└── README.md               # Documentation du projet
```

---

## Lancement en local

### 1. Installer les dépendances
```bash
npm install
```

### 2. Configurer les variables d'environnement
Copiez `.env.example` vers `.env` et renseignez un secret JWT fort :

```bash
cp .env.example .env
```

Exemple de génération d'une clé `JWT_SECRET` sécurisée :
```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Variables principales dans `.env` :
- `PORT=3000`
- `JWT_SECRET=...` (chaîne aléatoire d'au moins 32 caractères)
- `ADMIN_USERNAME=admin`
- `ADMIN_INITIAL_PASSWORD=` *(optionnel : laissez vide pour créer le mot de passe depuis l'interface au premier lancement sur `/admin`, ou renseignez un mot de passe robuste de 8+ caractères)*
- `COOKIE_SAMESITE=strict` *(recommandé en déploiement autonome)*
- `ENABLE_FRAME_DENY=true` *(active `X-Frame-Options: DENY` en déploiement autonome hors iframe)*

### 3. Démarrer le serveur
```bash
npm start
```
*(Ou `npm run dev` en développement avec `tsx`.)*

Au premier démarrage, le serveur initialise automatiquement :
1. Le fichier SQLite `database/the_hood.db` et les tables `admins`, `products` et `orders`.
2. **6 articles de démonstration** (2 Vêtements, 2 Casques, 2 Audiophones) prêts à la vente.

Ouvrez ensuite :
- **Boutique** : `http://localhost:3000`
- **Espace Administrateur** : `http://localhost:3000/admin`

---

## Accès Administrateur & Changement de mot de passe

### Première connexion (`/admin`)
- **Si `ADMIN_INITIAL_PASSWORD` est vide** : lors de votre première visite sur `/admin`, un écran **Configuration administrateur** unique vous permet de définir votre identifiant (`admin` par défaut) et votre mot de passe (8 caractères minimum). Une fois créé, cet écran se verrouille automatiquement.
- **Si `ADMIN_INITIAL_PASSWORD` est défini dans `.env`** : le compte est synchronisé automatiquement au démarrage avec l'identifiant `ADMIN_USERNAME` (par défaut `admin`) et le mot de passe défini dans `.env`.

### Comment changer le mot de passe administrateur ?
1. **Depuis l'interface web (recommandé)** :
   - Connectez-vous sur `/admin`.
   - Ouvrez l'onglet **Mot de passe & sécurité**.
   - Saisissez votre mot de passe actuel puis votre nouveau mot de passe (8 caractères minimum) et validez. Le nouveau mot de passe est immédiatement haché avec `bcrypt` (coût 12) et enregistré dans `database/the_hood.db`.
2. **Via les variables d'environnement** :
   - Mettez à jour `ADMIN_INITIAL_PASSWORD` dans votre fichier `.env` (ou vos secrets serveur) et redémarrez le serveur.

---

## Coordonnées officielles intégrées

- **Téléphone / Mobile Money / WhatsApp** : `+2250788884007`
- **Email** : `Grahammalick707@gmail.com`

Lorsqu'un client valide son panier, sa commande est enregistrée dans SQLite (avec recalcul des prix côté serveur) puis les boutons **Commander via WhatsApp** et **Confirmer par Email** ouvrent un message pré-rempli avec la référence de commande, le détail des articles et le montant total en FCFA.

---

## Mesures de sécurité implémentées

- **En-têtes HTTP (`helmet`)** : Content Security Policy stricte, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, et `X-Frame-Options: DENY` activable via `ENABLE_FRAME_DENY=true`.
- **Anti-injection SQL** : 100 % des requêtes SQLite utilisent des requêtes préparées paramétrées (`better-sqlite3`).
- **Authentification sécurisée** : Hachage `bcrypt` (12 rounds), jetons JWT stockés dans des cookies `HttpOnly` (`SameSite=Strict` en déploiement autonome), vérification constante anti-énumération et protection CSRF par en-tête/origine.
- **Anti-brute-force (`express-rate-limit`)** : Limitation stricte sur `/api/login` et `/api/admin/setup`, ainsi qu'une limite anti-spam sur `/api/orders`.
- **Protection XSS & Upload (`multer`)** : Nettoyage des entrées côté serveur, construction DOM sécurisée sans `innerHTML` côté client, restriction des uploads aux images `.jpg`, `.jpeg`, `.png`, `.webp` ($\le 5\text{ Mo}$) avec vérification de la signature binaire (magic bytes), renommage UUID aléatoire et contrôle de confinement de chemin.
