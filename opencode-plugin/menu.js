export function buildMenuOptions(data) {
  const options = []
  if (data.defaultAccess !== "all") {
    options.push({
      title: "Choose nodes…",
      value: "choose",
      description: "Select a subset for this session",
    })
  }

  if (
    data.defaultAccess !== "all" &&
    (data.grantAll || data.grantNodes.length)
  ) {
    options.push({
      title: "Revoke this session",
      value: "revoke",
      description: "Remove all tethergate access",
    })
  }

  options.push(
    {
      title: "Enroll a node…",
      value: "node-add",
      description: "Create a one-time installer command",
      category: "Nodes",
    },
    {
      title: "Create fleet installer…",
      value: "fleet-add",
      description: "One reusable one-liner for Tailscale machines",
      category: "Nodes",
    },
    {
      title: "Manage fleet installers…",
      value: "fleet-manage",
      description: "Review or revoke reusable installers",
      category: "Nodes",
    },
    {
      title: "Revoke a node…",
      value: "node-revoke",
      description: "Disable a node certificate immediately",
      category: "Nodes",
    },
    ...(data.nodes.some((node) => node.status === "quarantined")
      ? [
          {
            title: "Re-enable a quarantined node…",
            value: "node-reset",
            description: "Clear a safety-tripwire quarantine",
            category: "Nodes",
          },
        ]
      : []),
    {
      title: `Default for new sessions: ${data.defaultAccess}`,
      value: "default",
      description: "Explicit opt-in to allow every session",
      category: "Advanced",
    },
    {
      title: "Grant all nodes",
      value: "all",
      description: "Full access to every enrolled node",
      category: "Advanced",
    },
  )

  return options
}
