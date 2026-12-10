"""PyTorch and PyTorch Geometric neural network architectures for FraudRing AI."""
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import SAGEConv


class TransactionAutoencoder(nn.Module):
    """Symmetric bottleneck autoencoder trained on legitimate transactions for MSE anomaly detection."""

    def __init__(self, input_dim: int = 30, latent_dim: int = 6):
        super().__init__()
        self.input_dim = input_dim
        self.latent_dim = latent_dim

        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 20),
            nn.BatchNorm1d(20),
            nn.ReLU(),
            nn.Dropout(0.1),
            nn.Linear(20, 12),
            nn.ReLU(),
            nn.Linear(12, latent_dim),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 12),
            nn.ReLU(),
            nn.Linear(12, 20),
            nn.BatchNorm1d(20),
            nn.ReLU(),
            nn.Linear(20, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = self.encoder(x)
        return self.decoder(z)

    @torch.no_grad()
    def reconstruction_error(self, x: torch.Tensor) -> torch.Tensor:
        """Compute per-sample mean squared reconstruction error."""
        self.eval()
        reconstructed = self.forward(x)
        return torch.mean((x - reconstructed) ** 2, dim=1)


class FraudRingGNN(nn.Module):
    """2-layer PyTorch Geometric GraphSAGE network for coordinated account risk scoring."""

    def __init__(self, in_channels: int, hidden_channels: int = 32, dropout: float = 0.2):
        super().__init__()
        self.in_channels = in_channels
        self.hidden_channels = hidden_channels

        self.conv1 = SAGEConv(in_channels, hidden_channels)
        self.bn1 = nn.BatchNorm1d(hidden_channels)
        self.conv2 = SAGEConv(hidden_channels, hidden_channels)
        self.bn2 = nn.BatchNorm1d(hidden_channels)
        self.dropout = dropout
        self.classifier = nn.Sequential(
            nn.Linear(hidden_channels, 16),
            nn.ReLU(),
            nn.Linear(16, 1),
        )

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        h = self.conv1(x, edge_index)
        if h.size(0) > 1:
            h = self.bn1(h)
        h = F.relu(h)
        h = F.dropout(h, p=self.dropout, training=self.training)

        h2 = self.conv2(h, edge_index)
        if h2.size(0) > 1:
            h2 = self.bn2(h2)
        h = F.relu(h + h2)

        return self.classifier(h).squeeze(-1)
