#!/usr/bin/env php
<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use App\Audit\MySQLAuditor;
use App\Audit\PostgresAuditor;
use App\Demo\SqlInjectionDemo;

function readEnv(string $key, ?string $default = null): ?string {
	$value = getenv($key);
	return $value === false ? $default : $value;
}

function printHeader(string $title): void {
	fwrite(STDOUT, "\n==== {$title} ====\n");
}

// Load DSNs from env or prompt args
$cmd = $argv[1] ?? 'help';

switch ($cmd) {
	case 'audit:mysql':
		printHeader('Audit MySQL (OWASP checks)');
		$dsn = $argv[2] ?? (readEnv('MYSQL_DSN') ?? 'mysql:host=127.0.0.1;port=3306;dbname=information_schema');
		$user = $argv[3] ?? (readEnv('MYSQL_USER') ?? 'root');
		$pass = $argv[4] ?? (readEnv('MYSQL_PASSWORD') ?? '');
		$auditor = new MySQLAuditor($dsn, $user, $pass);
		$auditor->run();
		break;
	case 'audit:postgres':
		printHeader('Audit PostgreSQL (OWASP checks)');
		$dsn = $argv[2] ?? (readEnv('PG_DSN') ?? 'pgsql:host=127.0.0.1;port=5432;dbname=postgres');
		$user = $argv[3] ?? (readEnv('PG_USER') ?? 'postgres');
		$pass = $argv[4] ?? (readEnv('PG_PASSWORD') ?? '');
		$auditor = new PostgresAuditor($dsn, $user, $pass);
		$auditor->run();
		break;
	case 'demo:sqli':
		printHeader('Démo SQLi vs Requêtes préparées');
		$driver = $argv[2] ?? 'mysql'; // mysql|pgsql
		$dsn = $argv[3] ?? readEnv(strtoupper($driver) . '_DSN');
		$user = $argv[4] ?? readEnv(strtoupper($driver) . '_USER');
		$pass = $argv[5] ?? readEnv(strtoupper($driver) . '_PASSWORD');
		$demo = new SqlInjectionDemo($driver, $dsn, $user, $pass);
		$demo->run();
		break;
	default:
		fwrite(STDOUT, "Usage:\n");
		fwrite(STDOUT, "  php scripts/analyze.php audit:mysql [dsn user pass]\n");
		fwrite(STDOUT, "  php scripts/analyze.php audit:postgres [dsn user pass]\n");
		fwrite(STDOUT, "  php scripts/analyze.php demo:sqli [mysql|pgsql] [dsn user pass]\n");
		fwrite(STDOUT, "\nEnv support: MYSQL_DSN, MYSQL_USER, MYSQL_PASSWORD, PG_DSN, PG_USER, PG_PASSWORD\n");
		break;
}
