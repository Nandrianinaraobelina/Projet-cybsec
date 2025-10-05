<?php

declare(strict_types=1);

namespace App\Demo;

use PDO;
use PDOException;

class SqlInjectionDemo
{
	private PDO $pdo;

	public function __construct(private string $driver, private ?string $dsn, private ?string $username, private ?string $password)
	{
	}

	public function run(): void
	{
		if (!$this->dsn || !$this->username) {
			fwrite(STDERR, "Veuillez fournir DSN, utilisateur et mot de passe via args ou env.\n");
			return;
		}
		try {
			$this->pdo = new PDO($this->dsn, $this->username, (string)$this->password, [
				PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
				PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
			]);
		} catch (PDOException $e) {
			fwrite(STDERR, "Connexion échouée: {$e->getMessage()}\n");
			return;
		}

		fwrite(STDOUT, "Création table démo si absente...\n");
		$this->createDemoTable();

		$malicious = "' OR '1'='1";

		fwrite(STDOUT, "\n[INSECURE] Construction de requête concaténée...\n");
		$unsafe = $this->unsafeSearchUser($malicious);
		fwrite(STDOUT, "Résultat INSECURE: ".json_encode($unsafe)."\n");

		fwrite(STDOUT, "\n[SECURE] Requête préparée avec paramètre...\n");
		$safe = $this->safeSearchUser($malicious);
		fwrite(STDOUT, "Résultat SECURE: ".json_encode($safe)."\n");
	}

	private function createDemoTable(): void
	{
		$createSql = match ($this->driver) {
			'mysql' => "CREATE TABLE IF NOT EXISTS users_demo (id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(255) NOT NULL, secret VARCHAR(255) NOT NULL)",
			'pgsql', 'postgres' => "CREATE TABLE IF NOT EXISTS users_demo (id SERIAL PRIMARY KEY, username TEXT NOT NULL, secret TEXT NOT NULL)",
			default => throw new \InvalidArgumentException('Driver non supporté'),
		};
		$this->pdo->exec($createSql);
		// seed minimal
		$count = (int)$this->pdo->query("SELECT COUNT(*) AS c FROM users_demo")->fetch()['c'];
		if ($count === 0) {
			$stmt = $this->pdo->prepare("INSERT INTO users_demo(username, secret) VALUES (?, ?), (?, ?)");
			$stmt->execute(['admin', 'flag{top_secret}', 'alice', 'hello']);
		}
	}

	private function unsafeSearchUser(string $username): array
	{
		$sql = "SELECT id, username, secret FROM users_demo WHERE username = '".$username."'";
		return $this->pdo->query($sql)->fetchAll();
	}

	private function safeSearchUser(string $username): array
	{
		$stmt = $this->pdo->prepare("SELECT id, username, secret FROM users_demo WHERE username = :u");
		$stmt->execute([':u' => $username]);
		return $stmt->fetchAll();
	}
}
