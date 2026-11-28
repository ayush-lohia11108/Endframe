import { useState } from 'react'

function App() {
  const [count, setCount] = useState(0)

  return (
    <div className="min-h-screen flex flex-col items-center justify-center gap-4">
      <h1 className="text-4xl font-bold">Vite + React + Tailwind + shadcn/ui</h1>
      <button
        type="button"
        className="rounded-md bg-primary px-4 py-2 text-primary-foreground hover:bg-primary/90"
        onClick={() => setCount((count) => count + 1)}
      >
        Count is {count}
      </button>
      <p className="text-muted-foreground">
        Edit <code className="bg-muted px-1.5 py-0.5 rounded text-sm">src/App.tsx</code> and save to test HMR
      </p>
    </div>
  )
}

export default App
