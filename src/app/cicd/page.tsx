'use client';

import React, { useEffect, useState, useCallback } from 'react';
import { AppShell } from '@/components/layout/AppShell';
import { AuthGuard } from '@/components/auth/AuthGuard';
import { PipelineList } from '@/components/cicd/PipelineList';
import { PipelineDetail } from '@/components/cicd/PipelineDetail';
import { ConnectPipelineModal } from '@/components/cicd/ConnectPipelineModal';
import { cicdApi, type Pipeline } from '@/api/cicd';
import { GitBranch, Plus, AlertCircle } from 'lucide-react';

export default function CicdPage() {
    return (
        <AuthGuard>
            <CicdContent />
        </AuthGuard>
    );
}

function CicdContent() {
    const [pipelines, setPipelines] = useState<Pipeline[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [selectedPipeline, setSelectedPipeline] = useState<Pipeline | null>(null);
    const [showConnect, setShowConnect] = useState(false);

    const fetchPipelines = useCallback(async () => {
        setLoading(true);
        setError(null);
        try {
            const data = await cicdApi.listPipelines();
            setPipelines(data.pipelines);
        } catch (err: unknown) {
            setError((err as Record<string, string>)?.message || 'Failed to load pipelines');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchPipelines();
    }, [fetchPipelines]);

    const handleDelete = async (id: string) => {
        try {
            await cicdApi.deletePipeline(id);
            setPipelines((prev) => prev.filter((p) => p.id !== id));
            if (selectedPipeline?.id === id) setSelectedPipeline(null);
        } catch (err: unknown) {
            setError((err as Record<string, string>)?.message || 'Failed to delete pipeline');
        }
    };

    const handleCreated = (pipeline: Pipeline) => {
        setPipelines((prev) => [pipeline, ...prev]);
        setShowConnect(false);
        setSelectedPipeline(pipeline);
    };

    return (
        <AppShell>
            <div style={{ maxWidth: 1100, margin: '0 auto' }}>
                {/* Header */}
                <div className="flex items-center justify-between animate-fade-in" style={{ marginBottom: 24 }}>
                    <div>
                        <div className="flex items-center gap-3 mb-2">
                            <div className="highlight-box" style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                                <GitBranch style={{ width: 14, height: 14 }} /> CI/CD
                            </div>
                        </div>
                        <h1 style={{ fontSize: 28, fontWeight: 800, color: 'var(--text-primary)', letterSpacing: '-0.02em' }}>
                            CI/CD Pipelines
                        </h1>
                        <p style={{ fontSize: 14, color: 'var(--text-secondary)', marginTop: 4 }}>
                            Connect repositories, configure webhooks, and track security trends.
                        </p>
                    </div>
                    <button onClick={() => setShowConnect(true)} className="btn btn-primary" style={{ fontSize: 13, padding: '8px 16px' }}>
                        <Plus style={{ width: 16, height: 16 }} /> Connect Repo
                    </button>
                </div>

                {/* Error */}
                {error && (
                    <div style={{
                        marginBottom: 16, display: 'flex', alignItems: 'center', gap: 10,
                        padding: '12px 16px', borderRadius: 'var(--radius-md)',
                        background: 'var(--severity-critical-bg)', border: '1px solid var(--severity-critical)',
                    }}>
                        <AlertCircle style={{ width: 16, height: 16, color: 'var(--severity-critical)', flexShrink: 0 }} />
                        <p style={{ fontSize: 13, color: 'var(--severity-critical)' }}>{error}</p>
                    </div>
                )}

                {selectedPipeline ? (
                    <PipelineDetail
                        pipeline={selectedPipeline}
                        onBack={() => setSelectedPipeline(null)}
                        onDelete={handleDelete}
                    />
                ) : (
                    <PipelineList
                        pipelines={pipelines}
                        loading={loading}
                        onSelect={setSelectedPipeline}
                        onDelete={handleDelete}
                    />
                )}
            </div>

            <ConnectPipelineModal
                isOpen={showConnect}
                onClose={() => setShowConnect(false)}
                onCreated={handleCreated}
            />
        </AppShell>
    );
}
