export function PageHead({ title, note }: { title: string; note?: string }) {
  return (
    <div className="page-head">
      <h1>{title}</h1>
      {note && <p>{note}</p>}
    </div>
  )
}
