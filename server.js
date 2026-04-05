const express=require('express');
const cors=require('cors');
const mongoose=require('mongoose');
const bcrypt=require('bcryptjs');
const User=require('./models/User');
const jwt=require('jsonwebtoken');
require('dotenv').config();

const app=express();

app.use(express.json());
app.use(cors());
app.use(express.static('public'));

mongoose.connect(process.env.MONGO_URI)
.then(()=>console.log('mongodb connected'))
.catch(err=>console.error('mongodb error',err));

app.get('/api/health',(req,res)=>{
  res.json({status:'ok',message:'server is running'});
});

app.post('/api/register',async(req,res)=>{
  try{
    const{name,email,password}=req.body;

    if(!name || !email || !password)
      return res.status(400).json({message:'All fields are required'});

    if(await User.findOne({email}))
      return res.status(409).json({message:'Email already in use'});

    const hashed=await bcrypt.hash(password,12);

    const user=await User.create({name,email,password:hashed});

    res.status(201).json({message:'User created',user:{id:user._id,name:user.name,email:user.email}});

  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

app.post('/api/login',async(req,res)=>{
  try{
    const{email,password}=req.body;

    if(!email || !password)
      return res.status(400).json({message:'Email and password required'});

    const user=await User.findOne({email});
    if(!user)
      return res.status(401).json({message:'Invalid email or password'});

    const isMatch=await bcrypt.compare(password,user.password);
    if(!isMatch)
      return res.status(401).json({message:'Inavlid email or password'});

    const token=jwt.sign({id:user._id},process.env.JWT_SECRET,{expiresIn:'7d'});

    res.json({token,user:{id:user._id,name:user.name,email:user.email}});

  }catch(err){
    res.status(500).json({message:'server error'});
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});