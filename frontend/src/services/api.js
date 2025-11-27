import axios from 'axios';

const API_URL = 'http://localhost:8000';

export const analyzeUrl = async (url, scanContent = false) => {
  try {
    const response = await axios.post(`${API_URL}/analyze`, {
      url,
      scan_content: scanContent
    });
    return response.data;
  } catch (error) {
    console.error('Error analyzing URL:', error);
    throw error;
  }
};
