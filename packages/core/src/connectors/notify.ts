export interface NotificationOutcome {
  sent: boolean;
  channel: 'slack' | 'discord' | 'github' | 'none';
  reason?: string;
}

export async function dispatchOperationalAlert(params: {
  incidentId: string;
  status: string;
  title: string;
  summary: string;
}): Promise<NotificationOutcome[]> {
  const outcomes: NotificationOutcome[] = [];
  const slackUrl = process.env.SLACK_WEBHOOK_URL?.trim();
  const discordUrl = process.env.DISCORD_WEBHOOK_URL?.trim();
  const ghToken = process.env.GITHUB_TOKEN?.trim();
  const ghRepo = process.env.GITHUB_REPO?.trim();

  if (slackUrl) {
    try {
      const res = await fetch(slackUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text: `[RelayOps · ${params.status}] ${params.title}\nID: ${params.incidentId}\n${params.summary}`,
        }),
        signal: AbortSignal.timeout(4000),
      });
      outcomes.push({ sent: res.ok, channel: 'slack' });
    } catch (err) {
      outcomes.push({
        sent: false,
        channel: 'slack',
        reason: err instanceof Error ? err.message : 'Slack request failed',
      });
    }
  }

  if (discordUrl) {
    try {
      const res = await fetch(discordUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: `**[RelayOps · ${params.status}]** ${params.title}\n\`${params.incidentId}\` — ${params.summary}`,
        }),
        signal: AbortSignal.timeout(4000),
      });
      outcomes.push({ sent: res.ok, channel: 'discord' });
    } catch (err) {
      outcomes.push({
        sent: false,
        channel: 'discord',
        reason: err instanceof Error ? err.message : 'Discord request failed',
      });
    }
  }

  if (ghToken && ghRepo && (params.status === 'ESCALATED' || params.status === 'BLOCKED')) {
    try {
      const res = await fetch(`https://api.github.com/repos/${ghRepo}/issues`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${ghToken}`,
          Accept: 'application/vnd.github+json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          title: `[RelayOps ${params.status}] ${params.title}`,
          body: `Incident ID: \`${params.incidentId}\`\n\n${params.summary}`,
          labels: ['relayops', params.status.toLowerCase()],
        }),
        signal: AbortSignal.timeout(4000),
      });
      outcomes.push({ sent: res.ok, channel: 'github' });
    } catch (err) {
      outcomes.push({
        sent: false,
        channel: 'github',
        reason: err instanceof Error ? err.message : 'GitHub API failed',
      });
    }
  }

  if (outcomes.length === 0) {
    outcomes.push({ sent: false, channel: 'none', reason: 'No external alert connectors configured' });
  }

  return outcomes;
}
