# Campus — Student Portal

Portail universitaire responsive en HTML, CSS et JavaScript natif (ES modules), Supabase Auth/PostgreSQL/Storage, déployable sur Vercel. Aucun framework front-end ni clé `service_role` côté navigateur.

## Fonctionnalités présentes

- Connexion e-mail/mot de passe, création de compte étudiant avec confirmation e-mail, réinitialisation et changement du mot de passe, déconnexion.
- Tableau de bord personnalisé, cours auxquels on est inscrit, calendrier jour/semaine/mois, devoirs et remises de fichiers, notes, présences, ressources privées, annonces et profil.
- Préférences d’interface persistantes : thème clair/sombre et langues français, anglais et arabe avec prise en charge RTL.
- Enseignant : cours attribués, création de devoirs et d’annonces, accès aux remises et à la notation, saisie des présences et absences par cours; une absence crée une notification privée pour l’étudiant dans sa section Présences & absences.
- Administration : gestion des cours, séances et inscriptions; création de rôles personnalisés, matrice de permissions, attribution de rôles et d’accès par cours. Rôles préconfigurés : étudiant, enseignant, surveillant et administrateur; les droits sont appliqués par RLS PostgreSQL et Storage.
- RLS sur les tables de l’application et accès privé aux objets Storage; fichiers de 15 Mo maximum et types restreints.

## Supabase

Le schéma versionné se trouve dans `supabase/migrations/202612140001_initial_portal.sql`, avec le durcissement des remises dans `supabase/migrations/202612140002_submission_guard.sql`, le RBAC extensible dans `supabase/migrations/202612140003_role_permissions.sql`, le correctif de périmètre RBAC dans `supabase/migrations/202612140004_rbac_scope_hardening.sql` et les notifications d’absence dans `supabase/migrations/202612140005_absence_notifications.sql`. Les migrations ont été appliquées au projet Supabase existant. Elles configurent les profils créés via Auth, les rôles/permissions granulaires, les contrôles RLS et les deux buckets privés.

Pour le premier compte administrateur, créez et confirmez le compte normalement, puis faites une attribution explicite dans le SQL Editor sécurisé de Supabase :

```sql
update public.profiles set role = 'admin' where email = 'adresse-admin@exemple.ma';
```

Ne donnez jamais cette capacité à un formulaire public et protégez l’accès au SQL Editor. Les comptes ordinaires sont toujours créés en rôle `student`; un administrateur peut ensuite attribuer le rôle à un autre compte, jamais à lui-même via l’application.

Les comptes e-mail doivent être confirmés. Pour la production, configurez dans Supabase Auth l’URL de site et les URL de redirection correspondant au domaine Vercel ainsi qu’un fournisseur SMTP fiable. Par défaut, Supabase utilise le service e-mail de test soumis à des limites.

## Déploiement Vercel

Le point de terminaison `api/config.js` fournit au navigateur uniquement l’URL Supabase et la clé publique. Les seules variables nécessaires sont :

- `SUPABASE_URL`
- `SUPABASE_ANON_KEY` (clé `publishable` `sb_publishable_…` ou ancienne clé `anon` uniquement)

Elles sont à définir dans les environnements Production, Preview et Development du projet Vercel. La clé secrète `service_role` / `sb_secret_…` ne doit jamais être ajoutée au projet, au navigateur ou au dépôt. La page statique ne lit aucun fichier `.env`; la fonction expose la configuration publique au runtime. Voir `.env.example`.

## Vérifications et limites connues

- Vérifications effectuées : analyse syntaxique ES modules de `app.js` et `api/config.js`, validation JSON de `vercel.json`, `git diff --check`, test local de la fonction config (variables absentes et réponse publique), inspection distante de l’historique des migrations, RLS activée sur les 10 tables, 6 politiques Storage et 2 buckets privés limités à 15 Mo.
- Il faut faire un essai de parcours complet avec au moins un étudiant inscrit, un enseignant attribué et un administrateur initialisé; sans vrais comptes de test, les parcours Auth, politiques RLS inter-utilisateurs et uploads ne peuvent pas être simulés de bout en bout depuis un navigateur sans fabriquer des données réelles.
- Les règles SQL protègent les données côté serveur; elles ne remplacent pas l’audit de sécurité de production. Vérifiez aussi les réglages Auth, SMTP, sauvegardes, quotas, politique de rétention et le domaine de production.
- Les présences peuvent être saisies par e-mail lorsque l’enseignant a accès au profil étudiant inscrit. Le calendrier propose des vues jour, semaine et mois.
- Aucun chat temps réel ni notifications push n’est configuré. Les annonces constituent le canal de communication livré.
