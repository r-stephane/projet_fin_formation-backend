// backend/routes/clients.js
const bcrypt = require('bcrypt');
const express = require('express');
const router = express.Router(); 

const userModel = require('../models/userModel');

/* ==========================
   ROUTES UTILISATEURS
========================== */

// Création d'un client (Inscription)
router.post('/register', async (req, res) => {
  const { email, nom, prenom, password, confirm_password } = req.body;

  if (!email || !password || !nom || !prenom || !confirm_password) {
    return res.status(400).json({ message: 'Tous les champs sont requis (email, nom, prénom, mot de passe)' });
  }

  if (password !== confirm_password) {
    return res.status(400).json({ message: 'Le mot de passe et sa confirmation ne correspondent pas.' });
  }

  try {
    const existingUser = await userModel.findOne({ email });
    if (existingUser) return res.status(409).json({ message: 'Cet email existe déjà' });

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await userModel.create({ 
      email, 
      nom, 
      prenom, 
      password: hashedPassword, 
      confirm_password: hashedPassword,
      isActive: true, 
      isEmailVerified: false 
    });

    res.status(201).json({ 
      message: 'Client créé avec succès', 
      user: { email: user.email, id: user._id, nom: user.nom } 
    });
  } catch (error) {
    console.log(error);
    
    res.status(500).json({ message: 'Erreur lors de la création du client', error: error.message });
  }
});

// Connexion client
router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ message: 'Email et mot de passe requis' });

  try {
    const user = await userModel.findOne({ email });
    if (!user) return res.status(404).json({ message: 'Utilisateur introuvable' });

    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) return res.status(401).json({ message: 'Mot de passe ou email incorrect' });

    res.status(200).json({ 
      message: 'Connexion réussie', 
      user: { email: user.email, id: user._id } 
    });
  } catch (error) {
    res.status(500).json({ message: 'Erreur lors de la connexion', error: error.message });
  }
});

// Déconnexion
router.get('/logout', (req, res) => {
  res.status(200).json({ message: 'Déconnexion réussie. Veuillez supprimer le token côté client.' });
});

// Récupérer tous les clients
router.get('/clients', async (req, res) => {
  try {
    const clients = await userModel.find().select('-password');
    res.status(200).json(clients);
  } catch (error) {
    res.status(500).json({ message: 'Erreur lors de la récupération des clients', error: error.message });
  }
});

// Mettre à jour un client par son ID
router.patch('/:id', async (req, res) => {
  try {
    const updatedClient = await userModel.findByIdAndUpdate(req.params.id, req.body, { new: true }).select('-password');
    if (!updatedClient) return res.status(404).json({ message: 'Client non trouvé' });
    res.status(200).json({ message: 'Client mis à jour', client: updatedClient });
  } catch (error) {
    res.status(500).json({ message: 'Erreur lors de la mise à jour', error: error.message });
  }
});

// Supprimer un client par son ID
router.delete('/clients/:id', async (req, res) => {
  try {
    const deletedClient = await userModel.findByIdAndDelete(req.params.id);
    if (!deletedClient) return res.status(404).json({ message: 'Client non trouvé' });
    res.status(200).json({ message: 'Client supprimé' });
  } catch (error) {
    res.status(500).json({ message: 'Erreur lors de la suppression', error: error.message });
  }
});

// Mettre à jour le mot de passe
router.patch('/update-password/:id', async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword) return res.status(400).json({ message: 'Ancien et nouveau mots de passe requis.' });

  try {
    const user = await userModel.findById(req.params.id);
    if (!user) return res.status(404).json({ message: 'Utilisateur introuvable' });

    const isPasswordValid = await bcrypt.compare(oldPassword, user.password);
    if (!isPasswordValid) return res.status(401).json({ message: 'L\'ancien mot de passe est incorrect.' });

    user.password = await bcrypt.hash(newPassword, 10);
    await user.save();
    res.status(200).json({ message: 'Mot de passe mis à jour avec succès.' });
  } catch (error) {
    res.status(500).json({ message: 'Erreur lors de la mise à jour du mot de passe', error: error.message });
  }
});

// Réinitialisation mot de passe (non sécurisé)
router.patch('/forgot-password-unsafe', async (req, res) => {
  res.status(501).json({ message: 'Non implémenté. Nécessite un service d\'envoi d\'email avec token.' });
});

// Vérification email
router.patch('/verify-email', async (req, res) => {
  try {
    const { email } = req.body;
    const user = await userModel.findOne({ email });
    if (!user) return res.status(404).json({ message: 'Utilisateur introuvable' });

    user.isEmailVerified = true;
    await user.save();
    res.status(200).json({ message: 'Email vérifié' });
  } catch (error) {
    res.status(500).json({ message: 'Erreur lors de la vérification de l\'email', error: error.message });
  }
});

module.exports = router;
