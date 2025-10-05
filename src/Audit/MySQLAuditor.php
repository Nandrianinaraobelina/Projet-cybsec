<?php

declare(strict_types=1);

namespace App\Audit;

use PDO;
use PDOException;

class MySQLAuditor
{
	private PDO $pdo;

	public function __construct(private string $dsn, private string $username, private string $password)
	{
	}

	public function run(): void
	{
		try {
			$this->pdo = new PDO($this->dsn, $this->username, $this->password, [
				PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
				PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
			]);
		} catch (PDOException $e) {
			fwrite(STDERR, "Connexion MySQL échouée: {$e->getMessage()}\n");
			return;
		}

		$this->checkVersionAndSsl();
		$this->checkDangerousSettings();
		$this->checkUsersWithWildcardHosts();
		$this->checkUsersWithNoPassword();
		$this->checkUsersWithSuperPriv();
		$this->checkSchemaGrants();
	}

	private function checkVersionAndSsl(): void
	{
		$version = $this->pdo->query('SELECT VERSION() AS v')->fetch()['v'] ?? 'unknown';
		$ssl = $this->pdo->query("SHOW VARIABLES LIKE 'have_ssl'")->fetch()['Value'] ?? 'DISABLED';
		fwrite(STDOUT, "Version: {$version}\n");
		fwrite(STDOUT, "SSL: {$ssl}\n");
	}

	private function checkDangerousSettings(): void
	{
		$vars = [
			'sql_mode',
			'local_infile',
			'secure_file_priv',
			'log_bin_trust_function_creators',
			'skip_show_database',
		];
		$in = implode("','", $vars);
		$stmt = $this->pdo->query("SHOW VARIABLES WHERE Variable_name IN ('{$in}')");
		$rows = $stmt->fetchAll();
		fwrite(STDOUT, "Paramètres sensibles:\n");
		foreach ($rows as $row) {
			fwrite(STDOUT, "  {$row['Variable_name']} = {$row['Value']}\n");
		}
	}

	private function checkUsersWithWildcardHosts(): void
	{
		$stmt = $this->pdo->query("SELECT User, Host FROM mysql.user WHERE Host='%' OR Host='::%' OR Host='0.0.0.0'");
		$rows = $stmt->fetchAll();
		if ($rows) {
			fwrite(STDOUT, "Comptes exposés (Host wildcard):\n");
			foreach ($rows as $r) {
				fwrite(STDOUT, "  {$r['User']}@{$r['Host']}\n");
			}
		}
	}

	private function checkUsersWithNoPassword(): void
	{
		// Works for MySQL 5.7/8+ (authentication_string)
		$stmt = $this->pdo->query("SELECT User, Host FROM mysql.user WHERE (authentication_string IS NULL OR authentication_string='')");
		$rows = $stmt->fetchAll();
		if ($rows) {
			fwrite(STDOUT, "Comptes sans mot de passe:\n");
			foreach ($rows as $r) {
				fwrite(STDOUT, "  {$r['User']}@{$r['Host']}\n");
			}
		}
	}

	private function checkUsersWithSuperPriv(): void
	{
		$stmt = $this->pdo->query("SELECT User, Host FROM mysql.user WHERE Super_priv='Y'");
		$rows = $stmt->fetchAll();
		if ($rows) {
			fwrite(STDOUT, "Comptes avec SUPER:\n");
			foreach ($rows as $r) {
				fwrite(STDOUT, "  {$r['User']}@{$r['Host']}\n");
			}
		}
	}

	private function checkSchemaGrants(): void
	{
		$stmt = $this->pdo->query("SELECT grantee, table_schema, privilege_type FROM information_schema.schema_privileges ORDER BY table_schema, grantee");
		$rows = $stmt->fetchAll();
		fwrite(STDOUT, "Privilèges par schéma:\n");
		foreach ($rows as $r) {
			fwrite(STDOUT, "  {$r['table_schema']} - {$r['grantee']} => {$r['privilege_type']}\n");
		}
	}
}
