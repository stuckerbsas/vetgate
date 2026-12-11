<?php
// FIXTURE-RULES: PATH_TRAVERSAL, CMD_INJ

// preg_replace('/[^...]/', '', $x) with only word characters kept deletes every dot, slash and backslash: the
// result cannot leave the directory. A class that keeps '.' or '/' is no protection. A kept '-' can still start
// a command-line option.

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class ExportController
{
    public function __construct(private readonly string $dir) {}

    public function digitsOnly(Request $request): Response
    {
        $date = preg_replace('/[^0-9\-]/', '', (string) $request->query->get('date'));
        return new Response(file_get_contents(sprintf('%s/export-%s.csv', $this->dir, $date)));
    }

    public function wordOnly(Request $request): Response
    {
        $name = preg_replace('/[^A-Za-z0-9_]+/', '', (string) $request->query->get('name'));
        return new Response(file_get_contents($this->dir . '/' . $name . '.txt'));
    }

    public function keepsDots(Request $request): Response
    {
        $name = preg_replace('/[^a-z0-9.\/]/', '', (string) $request->query->get('name'));
        return new Response(file_get_contents($this->dir . '/' . $name)); // EXPECT: PATH_TRAVERSAL
    }

    public function replacedNotDeleted(Request $request): Response
    {
        $name = preg_replace('/[^a-z0-9]/', '.', (string) $request->query->get('name'));
        return new Response(file_get_contents($this->dir . '/' . $name)); // EXPECT: PATH_TRAVERSAL
    }

    public function dashToShell(Request $request): Response
    {
        $ref = preg_replace('/[^a-z0-9\-]/', '', (string) $request->query->get('ref'));
        return new Response(shell_exec('git show ' . $ref)); // EXPECT: CMD_INJ
    }
}
