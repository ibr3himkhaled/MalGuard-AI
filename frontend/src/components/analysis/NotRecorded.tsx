export function NotRecorded({ integration }: { integration: string }) {
  return (
    <div className="rounded-md border border-border bg-surface-2 p-3">
      <p className="text-[12px] text-text-subtle">
        <span className="font-semibold text-foreground">{integration}</span>{' '}
        not recorded
      </p>
    </div>
  )
}
