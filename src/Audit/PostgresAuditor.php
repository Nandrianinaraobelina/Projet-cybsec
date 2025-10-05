<?php

declare(strict_types=1);

namespace App\Audit;

use PDO;
use PDOException;

class PostgresAuditor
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
			fwrite(STDERR, "Connexion PostgreSQL échouée: {$e->getMessage()}\n");
			return;
		}

		$this->checkVersionAndSsl();
		$this->checkDangerousSettings();
		$this->checkRolesWithSuperuser();
		$this->checkRolesWithReplication();
		$this->checkDatabaseGrants();
	}

	private function checkVersionAndSsl(): void
	{
		$version = $this->pdo->query('SHOW server_version')->fetch()['server_version'] ?? 'unknown';
		$ssl = $this->pdo->query('SHOW ssl')->fetch()['ssl'] ?? 'off';
		fwrite(STDOUT, "Version: {$version}\n");
		fwrite(STDOUT, "SSL: {$ssl}\n");
	}

	private function checkDangerousSettings(): void
	{
		$keys = [
			'ssl',
			'password_encryption',
			'log_connections',
			'log_disconnections',
			'log_statement',
			'log_min_error_statement',
			'ssl_min_protocol_version',
		];
		fwrite(STDOUT, "Paramètres sensibles:\n");
		foreach ($keys as $k) {
			$stmt = $this->pdo->query("SHOW {$k}");
			$row = $stmt->fetch();
			$value = $row ? array_values($row)[0] : 'unknown';
			fwrite(STDOUT, "  {$k} = {$value}\n");
		}
	}

	private function checkRolesWithSuperuser(): void
	{
		$stmt = $this->pdo->query("SELECT rolname FROM pg_roles WHERE rolsuper IS TRUE");
		$rows = $stmt->fetchAll();
		if ($rows) {
			fwrite(STDOUT, "Rôles SUPERUSER:\n");
			foreach ($rows as $r) {
				fwrite(STDOUT, "  {$r['rolname']}\n");
			}
		}
	}

	private function checkRolesWithReplication(): void
	{
		$stmt = $this->pdo->query("SELECT rolname FROM pg_roles WHERE rolreplication IS TRUE");
		$rows = $stmt->fetchAll();
		if ($rows) {
			fwrite(STDOUT, "Rôles REPLICATION:\n");
			foreach ($rows as $r) {
				fwrite(STDOUT, "  {$r['rolname']}\n");
			}
		}
	}

	private function checkDatabaseGrants(): void
	{
		$sql = "SELECT d.datname, r.rolname, p.privilege_type
		FROM pg_database d
		JOIN information_schema.role_table_grants p ON p.table_catalog = d.datname
		JOIN pg_roles r ON r.rolname = p.grantee
		ORDER BY d.datname, r.rolname";
		try {
			$rows = $this->pdo->query($sql)->fetchAll();
			fwrite(STDOUT, "Privilèges par base:\n");
			foreach ($rows as $r) {
				fwrite(STDOUT, "  {$r['datname']} - {$r['rolname']} => {$r['privilege_type']}\n");
			}
		} catch (PDOException $e) {
			fwrite(STDOUT, "Info privilèges limitée (permissions manquantes).\n");
		}
	}
}
