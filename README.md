# Auditeur MySQL & PostgreSQL (PHP CLI)

Outil CLI pour auditer des instances MySQL et PostgreSQL et démontrer la prévention des injections SQL via requêtes préparées, en lien avec l'ASVS/Top 10 OWASP.

## Installation

```bash
cd "/run/media/generationlinux/5A5E29645E2939E1/PROJET/BugBounti PHP"
composer install
```

## Utilisation

Variables d'environnement (optionnelles):
- `MYSQL_DSN`, `MYSQL_USER`, `MYSQL_PASSWORD`
- `PG_DSN`, `PG_USER`, `PG_PASSWORD`

Exemples:

```bash
php scripts/analyze.php audit:mysql "mysql:host=127.0.0.1;port=3306;dbname=information_schema" root "votre_mot_de_passe"
php scripts/analyze.php audit:postgres "pgsql:host=127.0.0.1;port=5432;dbname=postgres" postgres "votre_mot_de_passe"
php scripts/analyze.php demo:sqli mysql "mysql:host=127.0.0.1;dbname=test" root "votre_mot_de_passe"
```





ILAINA IHAN KOA : 




sudo mysql -e "ALTER USER 'audit'@'127.0.0.1' IDENTIFIED BY 'MotDePasseForteneofetch';"
sudo mysql -e "GRANT SELECT, SHOW DATABASES ON *.* TO 'audit'@'127.0.0.1';"
sudo mysql -e "GRANT SELECT ON performance_schema.* TO 'audit'@'127.0.0.1';"
sudo mysql -e "GRANT SELECT ON mysql.* TO 'audit'@'127.0.0.1';"
sudo mysql -e "FLUSH PRIVILEGES;"



Tu as lancé mysql sans privilèges. Sur Debian/Kali, root MySQL est en auth unix_socket, donc il faut sudo.
Vérifier via socket avec sudo:

sudo mysql -S /var/run/mysqld/mysqld.sock -e "SHOW VARIABLES LIKE 'local_infile'; SHOW VARIABLES LIKE 'secure_file_priv';"


Variante explicite: 

sudo mysql -u root -S /var/run/mysqld/mysqld.sock -e "SHOW VARIABLES LIKE 'local_infile'; SHOW VARIABLES LIKE 'secure_file_priv';"


Ou via TCP avec le compte audit:

mysql -h 127.0.0.1 -P 3306 -u audit -p -e "SHOW VARIABLES LIKE 'local_infile'; SHOW VARIABLES LIKE 'secure_file_priv';"

Après vérification, relance l’audit:

php scripts/analyze.php audit:mysql "mysql:host=127.0.0.1;port=3306;dbname=information_schema" audit "MotDePasseForteneofetch"




VITA INY DE MIDITRA: 



Super, la configuration est maintenant correcte côté fichiers. Prochaines sécurisations à appliquer:

- Verrouiller le compte système mariadb.sys
```bash
sudo mysql -e "SELECT User,Host,account_locked FROM mysql.user WHERE User='mariadb.sys';"
sudo mysql -e "ALTER USER 'mariadb.sys'@'localhost' ACCOUNT LOCK;"

(RAHA MISY PROBLEME DE MIDITRA ETO SATRI ACCOUNT_LOCKED io TSY MBOLA AO: 

sudo mysql -e "SHOW CREATE USER 'mariadb.sys'@'localhost';"
sudo mysql -e "SELECT 

Tu dois voir un compte système (plugin type mysql.sys) et souvent déjà “ACCOUNT LOCK”.
Forcer le verrouillage (si possible)

sudo mysql -e "ALTER USER 'mariadb.sys'@'localhost' ACCOUNT LOCK;"

)
```

- Réduire SUPER pour `mysql@localhost` si non nécessaire
```bash
sudo mysql -e "SHOW GRANTS FOR 'mysql'@'localhost';"
# si SUPER apparaît:
sudo mysql -e "REVOKE SUPER ON *.* FROM 'mysql'@'localhost'; FLUSH PRIVILEGES;"
```

- Exiger SSL pour le compte d’audit (recommandé)
```bash
sudo mysql -e "ALTER USER 'audit'@'127.0.0.1' REQUIRE SSL;"
```

- Rejouer l’audit pour vérifier
```bash
php scripts/analyze.php audit:mysql "mysql:host=127.0.0.1;port=3306;dbname=information_schema" audit "MotDePasseForteneofetch"
```


(RAHA MISY ERREUR KOA:

Ton échec vient de l’option REQUIRE SSL que tu as appliquée à l’utilisateur `audit`: ta connexion PDO actuelle n’établit pas de TLS, donc le serveur refuse.

Corrections possibles (choisis une):

- Option rapide (tests locaux): autoriser sans SSL
```bash
sudo mysql -e "ALTER USER 'audit'@'127.0.0.1' REQUIRE NONE;"
php scripts/analyze.php audit:mysql "mysql:host=127.0.0.1;port=3306;dbname=information_schema" audit "MotDePasseForteneofetch"
```

- Variante socket/localhost (sans SSL)
```bash
sudo mysql -e "CREATE USER IF NOT EXISTS 'audit'@'localhost' IDENTIFIED BY 'MotDePasseForteneofetch';"
sudo mysql -e "GRANT SELECT, SHOW DATABASES ON *.* TO 'audit'@'localhost';"
sudo mysql -e "GRANT SELECT ON performance_schema.* TO 'audit'@'localhost';"
sudo mysql -e "GRANT SELECT ON mysql.* TO 'audit'@'localhost'; FLUSH PRIVILEGES;"
php scripts/analyze.php audit:mysql "mysql:unix_socket=/var/run/mysqld/mysqld.sock;dbname=information_schema" audit "MotDePasseForteneofetch"
```

- Garder REQUIRE SSL (recommandé en prod) → il faut connecter en TLS. On peut adapter le script pour passer les options SSL (CA/cert/clé) dans le DSN/PDO. Si tu veux, je modifie `scripts/analyze.php` pour accepter `--ssl-ca`, `--ssl-cert`, `--ssl-key`.


)






Optionnel:
- Nettoyer `sql_mode` si `NO_AUTO_CREATE_USER` est figé en conf (obsolète) dans `50-server.cnf`.
- Lancer l’audit PostgreSQL si présent:
```bash
php scripts/analyze.php audit:postgres "pgsql:host=127.0.0.1;port=5432;dbname=postgres" postgres "motdepasse"
```
- Tester la démo SQLi:
```bash
php scripts/analyze.php demo:sqli mysql "mysql:host=127.0.0.1;dbname=test" audit "MotDePasseForteneofetch"
```









L’erreur vient du fait que la base `test` n’existe pas et/ou que l’utilisateur `audit` n’a pas les droits de création. La démo crée une table `users_demo`, donc il lui faut au minimum CREATE/INSERT/SELECT sur une base.

Fais ceci:

- Créer la base et donner les droits nécessaires à audit
```bash
# en root via socket
sudo mysql -e "CREATE DATABASE IF NOT EXISTS test;"
sudo mysql -e "GRANT CREATE, INSERT, SELECT ON test.* TO 'audit'@'localhost';"
sudo mysql -e "GRANT CREATE, INSERT, SELECT ON test.* TO 'audit'@'127.0.0.1';"
sudo mysql -e "FLUSH PRIVILEGES;"
```

- Relancer la démo SQLi
```bash
php scripts/analyze.php demo:sqli mysql "mysql:host=127.0.0.1;dbname=test" audit "MotDePasseForteneofetch"
# ou via socket:
php scripts/analyze.php demo:sqli mysql "mysql:unix_socket=/var/run/mysqld/mysqld.sock;dbname=test" audit "MotDePasseForteneofetch"
```

Remarque: privilégie ces droits minimaux plutôt que ALL PRIVILEGES. Si tu préfères une autre base que `test`, remplace simplement le nom dans les commandes et dans le DSN.







## Contrôles effectués

- MySQL
  - Version, SSL activé
  - Paramètres sensibles: `sql_mode`, `local_infile`, `secure_file_priv`, etc.
  - Comptes avec host wildcard (`%`), comptes sans mot de passe, comptes avec `SUPER`
  - Privilèges par schéma
- PostgreSQL
  - Version, `ssl`
  - Paramètres sensibles: `password_encryption`, `log_*`, `ssl_min_protocol_version`
  - Rôles `SUPERUSER` et `REPLICATION`
  - Privilèges par base (si autorisés)

## OWASP mapping
- A03:2021 Injection / ASVS V5: Utilisation systématique de requêtes préparées (`demo:sqli`).
- A07:2021 Identification et AuthZ: Principe du moindre privilège (revue des rôles/privileges).
- A05:2021 Security Misconfiguration: Paramètres DB risqués (SSL, `local_infile`, logging).

## Sécurité SQL (rappel)
- Toujours utiliser PDO avec requêtes préparées et paramètres liés.
- Interdire la concaténation de fragments non fiables dans les requêtes.
- Comptes applicatifs sans privilèges administrateurs; rotation des mots de passe; SSL/TLS.
