'use client'
// React wrapper around the dependency-free 3D graph engine.
import { forwardRef, useEffect, useImperativeHandle, useRef } from 'react'
import { Graph3DEngine, type InEdge, type InNode, type LayoutName } from './engine'
import { NODE_COLORS, EDGE_COLORS, GRAPH_BG } from '@/components/graph/theme'

export type Graph3DHandle = {
    fit: () => void
    reset: () => void
    zoom: (factor: number) => void
    focus: (id: string) => void
    search: (q: string) => number
}

type Props = {
    nodes: InNode[]
    edges: InEdge[]
    layout: LayoutName
    motion: boolean
    hideOrphans: boolean
    onSelect: (id: string | null) => void
}

const Graph3D = forwardRef<Graph3DHandle, Props>(function Graph3D({ nodes, edges, layout, motion, hideOrphans, onSelect }, ref) {
    const canvasRef = useRef<HTMLCanvasElement>(null)
    const engineRef = useRef<Graph3DEngine | null>(null)
    const onSelectRef = useRef(onSelect)
    onSelectRef.current = onSelect

    useEffect(() => {
        if (!canvasRef.current) return
        let engine: Graph3DEngine | null = null
        try {
            engine = new Graph3DEngine(canvasRef.current, {
                nodeColors: NODE_COLORS,
                edgeColors: EDGE_COLORS,
                background: GRAPH_BG,
                onSelect: id => onSelectRef.current(id),
            })
            engineRef.current = engine
        } catch (err) { console.error('[Graph3D] init:', err) }
        return () => { engine?.destroy(); engineRef.current = null }
    }, [])

    // order matters: settings first so the first layout run uses them
    useEffect(() => { engineRef.current?.setMotion(motion) }, [motion])
    useEffect(() => { engineRef.current?.setHideOrphans(hideOrphans) }, [hideOrphans])
    useEffect(() => { engineRef.current?.setData(nodes, edges) }, [nodes, edges])
    useEffect(() => { engineRef.current?.setLayout(layout) }, [layout])

    useImperativeHandle(ref, () => ({
        fit: () => engineRef.current?.fit(true),
        reset: () => engineRef.current?.reset(),
        zoom: f => engineRef.current?.zoom(f),
        focus: id => engineRef.current?.focus(id),
        search: q => engineRef.current?.search(q) ?? 0,
    }), [])

    return <canvas ref={canvasRef} className="block w-full h-full" aria-label="3D permission graph. Drag to rotate, scroll to zoom, click an object for details." />
})

export default Graph3D
